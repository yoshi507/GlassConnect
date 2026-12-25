package com.yoshi507.glassconnect

/**
 * Pairing state machine (protocol v1, must match the Rust desktop).
 *
 * "Paired" means MUTUAL: feature messages may only flow after pairing has
 * been accepted on both sides of THIS connection. Being in the local
 * trusted store is not enough — the peer may have unpaired us, reset, or
 * never accepted — so a locally-trusted peer still goes through the
 * pair_request / pair_accept handshake on every connection (auto-accepted
 * without a dialog when the presented key matches the trusted key).
 *
 * Transitions:
 *  - initiator connects            -> AWAITING_PEER_ACCEPT (sends pair_request)
 *  - responder connects            -> AWAITING_PAIR_REQUEST
 *  - pair_request + trusted key    -> PAIRED (auto pair_accept, no dialog)
 *  - pair_request + unknown/changed-> AWAITING_LOCAL_ACCEPT (code dialog)
 *  - local user accepts            -> PAIRED (sends pair_accept first)
 *  - pair_accept received          -> PAIRED
 *  - feature msg from trusted peer while awaiting
 *                                  -> PAIRED (legacy peer that announces
 *                                     immediately; the X25519 session already
 *                                     proves it holds the trusted key, and
 *                                     sending features proves it trusts us)
 *  - pair_reject / local reject    -> REJECTED (connection closed)
 */
enum class PairState {
    AWAITING_PAIR_REQUEST,   // responder, nothing received yet
    AWAITING_PEER_ACCEPT,    // initiator, pair_request sent
    AWAITING_LOCAL_ACCEPT,   // pair_request received, dialog showing
    PAIRED,                  // mutual accept — features allowed
    REJECTED,
}

object Pairing {
    /** Only these may cross the wire before mutual pairing. */
    val ALLOWED_UNPAIRED = setOf("pair_request", "pair_accept", "pair_reject")

    /**
     * Ephemeral feature messages: suppressed (not queued) while unpaired.
     * They are re-sent by announce/periodic loops once paired, and a stale
     * copy delivered late would be wrong (old battery/clipboard/pointer).
     */
    val EPHEMERAL = setOf(
        "capabilities", "command_list", "battery", "battery_alert",
        "connectivity", "media", "clipboard", "notification",
        "notification_dismiss", "sms_received", "screen_frame",
        "file_chunk", "file_progress", "remote_input", "screen_input",
        // Acks are only meaningful for the live paired session that asked;
        // never queue one to flush after a later pairing.
        "action_result",
    )

    fun allowedUnpaired(type: String): Boolean = type in ALLOWED_UNPAIRED

    enum class Gate { SEND, QUEUE, SUPPRESS }

    /** Decide what happens to an outgoing message in [state]. */
    fun gate(state: PairState, type: String): Gate = when {
        allowedUnpaired(type) -> Gate.SEND
        state == PairState.PAIRED -> Gate.SEND
        state == PairState.REJECTED -> Gate.SUPPRESS
        type in EPHEMERAL -> Gate.SUPPRESS
        else -> Gate.QUEUE // user-intent actions flush after pairing
    }

    /** Announce-state types held (latest per type) pre-pair, replayed on
     *  accept — mirrors Rust is_announce_state / PairingGate. */
    val ANNOUNCE_STATE = setOf(
        "capabilities", "command_list", "battery", "connectivity", "media")

    /** Incoming feature message handling before mutual pairing. */
    enum class Inbound { PROCESS, QUEUE_ANNOUNCE, DROP, CONFIRM_THEN_PROCESS }

    fun inbound(state: PairState, type: String, locallyTrusted: Boolean): Inbound = when {
        allowedUnpaired(type) -> Inbound.PROCESS
        state == PairState.PAIRED -> Inbound.PROCESS
        // Trusted peer already sending features = it trusts us too
        // (desktop announces immediately when it trusts us): mutual.
        locallyTrusted && state != PairState.REJECTED -> Inbound.CONFIRM_THEN_PROCESS
        // Asymmetric trust: peer thinks it is paired, we do not. Never
        // disconnect, never deliver, never log per message — hold the
        // announce state and surface the accept dialog with the code.
        type in ANNOUNCE_STATE -> Inbound.QUEUE_ANNOUNCE
        else -> Inbound.DROP
    }

    /**
     * Simultaneous-connect dedupe: both sides deterministically keep the
     * connection initiated by the lexicographically smaller device id and
     * close the other, so the two ends never keep different sockets
     * (which split counters/announces across connections).
     * Returns true if a connection with this initiator role should win.
     */
    fun keepConnection(myId: String, peerId: String, iAmInitiator: Boolean): Boolean =
        if (myId < peerId) iAmInitiator else !iAmInitiator

    /** Mirrors Rust keep_new_connection: same-direction duplicate keeps
     *  the newest; glare keeps smaller-device-id-initiated. */
    fun keepNewConnection(myId: String, peerId: String,
                          existingInitiator: Boolean, newInitiator: Boolean): Boolean =
        if (existingInitiator == newInitiator) true
        else keepConnection(myId, peerId, newInitiator)

    /** Reconnect backoff: 2s doubling to a 60s cap, per failure streak. */
    fun backoffMs(failures: Int): Long =
        if (failures <= 0) 0L else minOf(60_000L, 2_000L shl minOf(failures - 1, 5))
}
