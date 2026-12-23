package com.yoshi507.glassconnect

import android.content.Context
import android.content.SharedPreferences
import android.os.Build
import org.json.JSONArray
import org.json.JSONObject
import java.util.UUID

data class Trusted(val id: String, val name: String, val type: String, val pubkey: String)
data class AllowCmd(val name: String, val action: String) // action = built-in action id, never shell

/** Identity, trusted devices, feature toggles. Private app storage only. */
class Store(context: Context) {
    private val prefs: SharedPreferences =
        context.getSharedPreferences("glassconnect", Context.MODE_PRIVATE)

    val deviceId: String = prefs.getString("id", null) ?: UUID.randomUUID().toString().also {
        prefs.edit().putString("id", it).apply()
    }
    var deviceName: String
        get() = prefs.getString("name", null) ?: (Build.MODEL ?: "Android phone")
        set(v) { prefs.edit().putString("name", v).apply() }

    val secret: ByteArray by lazy {
        prefs.getString("secret_b64", null)?.let { Crypto.unb64(it) } ?: Crypto.randomBytes(32).also {
            prefs.edit().putString("secret_b64", Crypto.b64(it)).apply()
        }
    }
    val publicB64: String by lazy { Crypto.b64(Crypto.publicKey(secret)) }

    fun trusted(): MutableMap<String, Trusted> {
        val out = mutableMapOf<String, Trusted>()
        try {
            val arr = JSONArray(prefs.getString("trusted", "[]"))
            for (i in 0 until arr.length()) {
                val o = arr.getJSONObject(i)
                out[o.getString("id")] = Trusted(o.getString("id"), o.optString("name"),
                    o.optString("type"), o.getString("pubkey"))
            }
        } catch (_: Exception) {}
        return out
    }
    fun saveTrusted(map: Map<String, Trusted>) {
        val arr = JSONArray()
        map.values.forEach {
            arr.put(JSONObject().put("id", it.id).put("name", it.name)
                .put("type", it.type).put("pubkey", it.pubkey))
        }
        prefs.edit().putString("trusted", arr.toString()).apply()
    }

    companion object {
        val FEATURES = listOf(
            "clipboard" to "Clipboard sync",
            "notifications" to "Notification sync",
            "files" to "File transfer & browsing",
            "sms" to "SMS view/send",
            "media" to "Media control",
            "remote_input" to "Remote mouse/keyboard (incoming)",
            "presentation" to "Presentation remote (incoming)",
            "run_commands" to "Run allowlisted actions (incoming)",
            "screen_view" to "Desktop can view this phone's screen",
            "screen_share" to "View/control desktop screen here",
            "share" to "Share text/URL (incoming)",
            "find" to "Find my phone ring (incoming)",
            "lock_remote" to "Desktop can lock this phone",
        )
    }
    fun toggle(feature: String): Boolean = prefs.getBoolean("feat_$feature", true)
    fun setToggle(feature: String, on: Boolean) { prefs.edit().putBoolean("feat_$feature", on).apply() }

    /** User-configured allowlist: name -> built-in action. No shell, ever. */
    fun commands(): MutableList<AllowCmd> {
        val out = mutableListOf<AllowCmd>()
        try {
            val arr = JSONArray(prefs.getString("commands", "[]"))
            for (i in 0 until arr.length()) {
                val o = arr.getJSONObject(i)
                out.add(AllowCmd(o.getString("name"), o.getString("action")))
            }
        } catch (_: Exception) {}
        return out
    }
    fun saveCommands(list: List<AllowCmd>) {
        val arr = JSONArray()
        list.forEach { arr.put(JSONObject().put("name", it.name).put("action", it.action)) }
        prefs.edit().putString("commands", arr.toString()).apply()
    }

    var sharedFolderUri: String
        get() = prefs.getString("shared_uri", "") ?: ""
        set(v) { prefs.edit().putString("shared_uri", v).apply() }
    var sharedFolderName: String
        get() = prefs.getString("shared_name", "") ?: ""
        set(v) { prefs.edit().putString("shared_name", v).apply() }
    var autostart: Boolean
        get() = prefs.getBoolean("autostart", true)
        set(v) { prefs.edit().putBoolean("autostart", v).apply() }
    var onboarded: Boolean
        get() = prefs.getBoolean("onboarded", false)
        set(v) { prefs.edit().putBoolean("onboarded", v).apply() }
}
