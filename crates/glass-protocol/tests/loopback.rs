//! Two in-process peers over loopback TCP: handshake, pairing, ping/pong,
//! clipboard, chunked file transfer with sha256, and a screen frame.
use glass_protocol::*;
use std::net::{TcpListener, TcpStream};

#[test]
fn loopback_pair_ping_clipboard_file_screen() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let phone = Identity::generate();
    let desktop = Identity::generate();

    let server = std::thread::spawn(move || {
        let (mut stream, _) = listener.accept().unwrap();
        let mut s = handshake_responder(&mut stream, &desktop, "desktop-1", "Acer", "desktop").unwrap();
        // Pairing: request arrives, code must match what initiator derived.
        let req = s.recv_msg(&mut stream).unwrap();
        assert!(matches!(req, Message::PairRequest { .. }));
        s.send_msg(&mut stream, &Message::PairAccept {}).unwrap();
        // Ping -> pong
        assert_eq!(s.recv_msg(&mut stream).unwrap(), Message::Ping { msg: "hi".into() });
        s.send_msg(&mut stream, &Message::Pong {}).unwrap();
        // Clipboard
        assert_eq!(
            s.recv_msg(&mut stream).unwrap(),
            Message::Clipboard { text: "copied text".into() }
        );
        // File transfer
        let offer = s.recv_msg(&mut stream).unwrap();
        let (tid, size) = match offer {
            Message::FileOffer { transfer_id, size, .. } => (transfer_id, size),
            other => panic!("expected file_offer, got {other:?}"),
        };
        s.send_msg(&mut stream, &Message::FileAccept { transfer_id: tid.clone() }).unwrap();
        let mut re = Reassembler::new();
        let data = loop {
            match s.recv_msg(&mut stream).unwrap() {
                Message::FileChunk { seq, data_b64, .. } => { re.add(seq, &data_b64).unwrap(); }
                Message::FileDone { sha256, .. } => break re.finish(&sha256).unwrap(),
                other => panic!("unexpected {other:?}"),
            }
        };
        assert_eq!(data.len() as u64, size);
        // Screen frame
        match s.recv_msg(&mut stream).unwrap() {
            Message::ScreenFrame { seq, width, height, jpeg_b64 } => {
                assert_eq!((seq, width, height), (1, 320, 240));
                assert_eq!(&unb64(&jpeg_b64).unwrap()[..2], &[0xFF, 0xD8]); // JPEG SOI
            }
            other => panic!("expected screen_frame, got {other:?}"),
        }
        (s.pairing_code.clone(), data)
    });

    let mut stream = TcpStream::connect(addr).unwrap();
    let mut s = handshake_initiator(&mut stream, &phone, "phone-1", "Galaxy", "phone", true).unwrap();
    s.send_msg(&mut stream, &Message::PairRequest { name: "Galaxy".into() }).unwrap();
    assert_eq!(s.recv_msg(&mut stream).unwrap(), Message::PairAccept {});
    s.send_msg(&mut stream, &Message::Ping { msg: "hi".into() }).unwrap();
    assert_eq!(s.recv_msg(&mut stream).unwrap(), Message::Pong {});
    s.send_msg(&mut stream, &Message::Clipboard { text: "copied text".into() }).unwrap();

    let data: Vec<u8> = (0..300_000u32).map(|i| (i % 253) as u8).collect();
    s.send_msg(&mut stream, &Message::FileOffer {
        transfer_id: "t1".into(), name: "blob.bin".into(),
        size: data.len() as u64, mime: "application/octet-stream".into(),
    }).unwrap();
    assert!(matches!(s.recv_msg(&mut stream).unwrap(), Message::FileAccept { .. }));
    for chunk in chunk_file("t1", &data) {
        s.send_msg(&mut stream, &chunk).unwrap();
    }
    s.send_msg(&mut stream, &Message::FileDone {
        transfer_id: "t1".into(), sha256: sha256_hex(&data),
    }).unwrap();
    s.send_msg(&mut stream, &Message::ScreenFrame {
        seq: 1, width: 320, height: 240,
        jpeg_b64: b64(&[0xFF, 0xD8, 0xFF, 0xE0, 0, 0x10]),
    }).unwrap();

    let (server_code, received) = server.join().unwrap();
    assert_eq!(server_code, s.pairing_code, "pairing code must match on both sides");
    assert_eq!(received, data);
}

#[test]
fn unpaired_message_is_identifiable_for_rejection() {
    // The transport delivers it; the app layer must drop it via allowed_unpaired.
    assert!(!allowed_unpaired(&Message::RunCommand { name: "x".into() }));
    assert!(!allowed_unpaired(&Message::Lock {}));
    assert!(allowed_unpaired(&Message::PairReject {}));
}

/// Regression test for Oliver's Pi 5 + S23+ pairing loop (v0.2.1):
/// asymmetric trust. The phone already trusts the desktop, so on connect it
/// sends NO pair_request — just its announce burst (capabilities,
/// command_list, battery, connectivity, media) — while the desktop does not
/// trust the phone. Old behaviour: desktop rejected every message, showed
/// no accept UI, and one reordered frame then killed the connection with
/// "decryption/authentication failed"; reconnect repeated forever.
///
/// New behaviour proven here over real TCP+crypto: the desktop gate queues
/// the announce burst, surfaces pairing, sends its own pair_request as
/// responder, tolerates reordered frames, and after the phone's pair_accept
/// the queued state replays and feature traffic flows.
#[test]
fn asymmetric_trust_phone_announces_before_pairing() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let phone = Identity::generate();
    let desktop = Identity::generate();

    let server = std::thread::spawn(move || {
        let (mut stream, _) = listener.accept().unwrap();
        let mut s = handshake_responder(&mut stream, &desktop, "pi-1", "Pi", "desktop").unwrap();
        // Desktop does NOT trust the phone.
        let mut gate = PairingGate::new(false);
        assert!(gate.should_send_pair_request(), "responder asks to pair too");
        s.send_msg(&mut stream, &Message::PairRequest { name: "Pi".into() }).unwrap();

        // Phone's announce burst arrives (two frames deliberately swapped
        // on the wire by the sender below — must not disconnect).
        let mut queued_actions = Vec::new();
        for _ in 0..5 {
            let msg = s.recv_msg(&mut stream).unwrap();
            queued_actions.push(gate.on_incoming(&msg));
        }
        assert!(queued_actions.iter().all(|a| *a == GateAction::QueuedPrePair), "{queued_actions:?}");
        assert!(gate.pre_pair_feature_seen(), "UI must surface pairing panel");
        assert_eq!(gate.pre_pair_count, 5);

        // Phone accepts our pair_request.
        let msg = s.recv_msg(&mut stream).unwrap();
        assert_eq!(gate.on_incoming(&msg), GateAction::PairedNow);
        let replay = gate.take_queued();
        assert_eq!(replay.len(), 5, "announce state replays on accept");
        assert!(replay.iter().any(|m| matches!(m, Message::Battery { level: 87, .. })));
        assert!(replay.iter().any(|m| matches!(m, Message::Capabilities { .. })));

        // Feature traffic now flows both ways.
        assert_eq!(
            gate.on_incoming(&s.recv_msg(&mut stream).unwrap()),
            GateAction::Deliver
        );
        s.send_msg(&mut stream, &Message::Pong {}).unwrap();
        s.pairing_code.clone()
    });

    let mut stream = TcpStream::connect(addr).unwrap();
    let mut s = handshake_initiator(&mut stream, &phone, "phone-1", "SM-S916B", "phone", false).unwrap();
    // Phone trusts the desktop: announce burst, no pair_request. Encrypt
    // first, then write two frames swapped to simulate the Android
    // encrypt/write race between threads.
    let burst = [
        Message::Capabilities { features: vec!["media".into(), "battery".into()] },
        Message::CommandList { names: vec![] },
        Message::Battery { level: 87, charging: false },
        Message::Connectivity { signal: -1, network: "Wi-Fi".into() },
        Message::Media { title: "Song".into(), artist: "Artist".into(), playing: true, volume: 40 },
    ];
    let wires: Vec<Vec<u8>> = burst
        .iter()
        .map(|m| s.send.encrypt(&serde_json::to_vec(m).unwrap()).unwrap())
        .collect();
    for i in [0usize, 2, 1, 3, 4] {
        write_frame(&mut stream, &wires[i]).unwrap();
    }
    // Desktop's pair_request arrives; phone user accepts (idempotent even
    // though the phone already trusted the desktop).
    assert!(matches!(s.recv_msg(&mut stream).unwrap(), Message::PairRequest { .. }));
    s.send_msg(&mut stream, &Message::PairAccept {}).unwrap();
    s.send_msg(&mut stream, &Message::Ping { msg: "after pairing".into() }).unwrap();
    assert_eq!(s.recv_msg(&mut stream).unwrap(), Message::Pong {});

    let server_code = server.join().unwrap();
    assert_eq!(server_code, s.pairing_code);
}
