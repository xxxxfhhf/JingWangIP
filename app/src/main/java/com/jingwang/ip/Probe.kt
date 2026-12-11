package com.jingwang.ip

import android.content.Context
import android.net.ConnectivityManager
import android.net.NetworkCapabilities
import android.os.SystemClock
import org.json.JSONObject
import java.net.HttpURLConnection
import java.net.URL
import java.net.URLEncoder
import java.util.concurrent.Executors
import java.util.concurrent.Callable

object Probe {
    data class Result(val code: Int, val body: String, val ms: Long)
    private val pool = Executors.newFixedThreadPool(6)
    fun vpn(context: Context): Boolean {
        val cm = context.getSystemService(ConnectivityManager::class.java)
        return cm.getNetworkCapabilities(cm.activeNetwork)?.hasTransport(NetworkCapabilities.TRANSPORT_VPN) == true
    }
    private fun get(url: String, headers: Map<String,String> = emptyMap(), readBody: Boolean = true): Result {
        val start = SystemClock.elapsedRealtime()
        var connection: HttpURLConnection? = null
        return try {
            val c = URL(url).openConnection() as HttpURLConnection
            connection = c
            c.connectTimeout = 6000; c.readTimeout = 6000; c.instanceFollowRedirects = false
            c.setRequestProperty("User-Agent", "JingWangIP/0.1 (network diagnostics)")
            headers.forEach { (k,v) -> c.setRequestProperty(k,v) }
            val code = c.responseCode
            val body = if (readBody && code in 200..299) c.inputStream.bufferedReader().use { reader ->
                val chars = CharArray(4096); val out = StringBuilder()
                while (out.length < 65536) { val n = reader.read(chars); if (n < 0) break; out.append(chars,0,n) }; out.toString()
            } else ""
            Result(code,body,SystemClock.elapsedRealtime()-start)
        } catch (_: Exception) { Result(0,"",SystemClock.elapsedRealtime()-start) } finally { connection?.disconnect() }
    }
    private fun json(r: Result): JSONObject? = if (r.code in 200..299) runCatching { JSONObject(r.body) }.getOrNull() else null
    private fun validIp(s: String): String? = s.trim().takeIf { it.length in 3..45 && it.matches(Regex("[0-9a-fA-F:.]+")) && (it.contains('.') || it.contains(':')) }
    private fun encode(s: String) = URLEncoder.encode(s,"UTF-8")
    private fun flag(o: JSONObject?, key: String): Boolean? = o?.opt(key) as? Boolean
    private var cacheIp = ""; private var cacheAt = 0L; private var cacheKeyPair = Pair("", ""); private var cached = JSONObject()
    @Synchronized fun scan(context: Context, deep: Boolean): JSONObject {
        val prefs = context.getSharedPreferences("net",Context.MODE_PRIVATE)
        val vpnBefore = vpn(context)
        val cm = context.getSystemService(ConnectivityManager::class.java)
        val networkBefore = cm.activeNetwork
        val jobs = linkedMapOf("IPv4" to "https://api.ipify.org", "IPv6" to "https://api6.ipify.org", "Claude" to "https://claude.ai/", "ChatGPT" to "https://chatgpt.com/", "Gemini" to "https://gemini.google.com/", "GitHub" to "https://github.com/", "Google" to "https://www.google.com/")
        val tasks = jobs.mapValues { (k,v) -> pool.submit(Callable { get(v, readBody = k.startsWith("IP")) }) }
        val results = tasks.mapValues { it.value.get() }
        val ip4 = validIp(results.getValue("IPv4").body); val ip6 = validIp(results.getValue("IPv6").body)
        val ip = ip4 ?: ip6
        val providers = JSONObject(); val checks = JSONObject()
        for ((name,r) in results) if (!name.startsWith("IP")) checks.put(name,JSONObject().put("code",r.code).put("ms",r.ms))
        val keyA = prefs.getString("ipapi", "").orEmpty(); val keyB = prefs.getString("abuse", "").orEmpty()
        if (ip != null) {
            val now = SystemClock.elapsedRealtime()
            if (deep || ip != cacheIp || cacheKeyPair != Pair(keyA,keyB) || now-cacheAt > 30*60*1000L) {
                val a = pool.submit(Callable { get("https://api.ipapi.is/?q=${encode(ip)}", if (keyA.isBlank()) emptyMap() else mapOf("Authorization" to "Bearer $keyA")) })
                val b = if (keyB.isBlank()) null else pool.submit(Callable { get("https://api.abuseipdb.com/api/v2/check?ipAddress=${encode(ip)}&maxAgeInDays=90",mapOf("Key" to keyB,"Accept" to "application/json")) })
                val ar = a.get(); val br = b?.get(); val aj = json(ar); val bj = br?.let { json(it) }?.optJSONObject("data")
                val new = JSONObject().put("sourceA",ar.code).put("sourceB",br?.code ?: -1)
                new.put("country",aj?.optJSONObject("location")?.optString("country") ?: "未知")
                new.put("asn",aj?.optJSONObject("asn")?.optString("asn") ?: "未知")
                new.put("org",aj?.optJSONObject("company")?.optString("name") ?: "未知")
                for (k in listOf("is_datacenter","is_vpn","is_proxy","is_tor","is_abuser","is_mobile")) new.put(k,flag(aj,k) ?: JSONObject.NULL)
                val abuse = bj?.optInt("abuseConfidenceScore",-1)?.takeIf { it in 0..100 }
                new.put("abuse",abuse ?: JSONObject.NULL).put("reports",bj?.optInt("totalReports",-1) ?: -1)
                new.put("score",Score.reputation(abuse,flag(aj,"is_abuser")) ?: JSONObject.NULL)
                new.put("checkedAt",System.currentTimeMillis()); cached = new; cacheIp = ip; cacheKeyPair = Pair(keyA,keyB); cacheAt = now
            }
            val keys = cached.keys(); while (keys.hasNext()) { val k = keys.next(); providers.put(k,cached.get(k)) }
        }
        val stable = networkBefore != null && networkBefore == cm.activeNetwork && vpnBefore == vpn(context)
        return JSONObject().put("time",System.currentTimeMillis()).put("vpn",vpnBefore).put("stable",stable).put("ip",ip ?: "").put("ipv4",ip4 ?: "未知").put("ipv6",ip6 ?: "未测得").put("dns",cm.getLinkProperties(cm.activeNetwork)?.dnsServers?.joinToString { it.hostAddress ?: "?" } ?: "未知").put("providers",providers).put("checks",checks).put("latency", if (ip != null) results.getValue(if (ip4 != null) "IPv4" else "IPv6").ms else -1)
    }
}
