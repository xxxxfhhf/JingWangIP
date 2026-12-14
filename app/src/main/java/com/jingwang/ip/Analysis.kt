package com.jingwang.ip

import org.json.JSONObject
import org.json.JSONArray
import java.net.Inet6Address
import java.net.InetAddress
import java.util.Locale
import kotlin.math.abs
import kotlin.math.roundToInt

internal fun JSONObject.str(key: String, fallback: String = ""): String =
    if (isNull(key)) fallback else optString(key).trim().ifBlank { fallback }
internal fun JSONObject.child(key: String) = optJSONObject(key) ?: JSONObject()
internal fun JSONObject.flag(key: String) = opt(key) as? Boolean
internal fun JSONObject.number(key: String) = (opt(key) as? Number)?.let {
    it.toInt().takeIf { value -> value.toDouble() == it.toDouble() }
}
internal fun JSONObject.percent(key: String) = number(key)?.takeIf { it in 0..100 }
internal fun JSONObject.valid() = optBoolean("stable") && str("ip").isNotBlank()
internal val sites = linkedMapOf("Claude" to "claude.ai", "ChatGPT" to "chatgpt.com", "Gemini" to "gemini.google.com", "GitHub" to "github.com", "Google" to "www.google.com")

internal object Address {
    // Parse only literals. Reject private, test and synthetic addresses before sending to data providers.
    private val v6Chars = Regex("[a-fA-F0-9:]+")
    private val v4Part = Regex("0|[1-9][0-9]{0,2}")
    fun public(raw: String, family: Int = 0): String? {
        val s = raw.trim()
        if (s.length !in 3..45) return null
        if (':' in s) {
            if (family == 4 || !v6Chars.matches(s)) return null
            val addr = runCatching { InetAddress.getByName(s) }.getOrNull() as? Inet6Address ?: return null
            val bytes = addr.address
            if ((bytes[0].toInt() and 0xe0) != 0x20) return null
            if (bytes[0].toInt() == 32 && bytes[1].toInt() == 1 && bytes[2].toInt() == 13 && bytes[3].toInt() == -72) return null
            val groups = (0..7).map { ((bytes[it*2].toInt() and 255) * 256 + (bytes[it*2+1].toInt() and 255)).toString(16) }
            var start = -1
            var count = 1
            for (i in groups.indices) {
                val n = groups.drop(i).takeWhile { it == "0" }.size
                if (n > count) { start = i; count = n }
            }
            return if (start < 0) groups.joinToString(":")
            else groups.take(start).joinToString(":") + "::" + groups.drop(start+count).joinToString(":")
        }
        if (family == 6) return null
        val parts = s.split('.')
        if (parts.size != 4 || parts.any { !v4Part.matches(it) || it.toInt() > 255 }) return null
        val (a,b,c) = parts.map { it.toInt() }
        if (a == 0 || a == 10 || a == 127 || a >= 224 || a == 100 && b in 64..127 ||
            a == 169 && b == 254 || a == 172 && b in 16..31 || a == 192 && (b == 168 || b == 0 && c in listOf(0,2)) ||
            a == 198 && (b in 18..19 || b == 51 && c == 100) || a == 203 && b == 0 && c == 113) return null
        return s
    }
    fun hide(ip: String): String = when {
        ip.isEmpty() -> "未测得"
        ':' in ip -> ip.split(':').take(2).joinToString(":") + ":••••"
        '.' in ip -> ip.substringBeforeLast('.').substringBeforeLast('.') + ".•••.•••"
        else -> "已隐藏"
    }
}

internal data class HttpResult(val code: Int, val body: String = "", val ms: Long = 0, val error: String = "") {
    fun state(): String = when {
        error.isNotBlank() -> error
        code in 200..299 -> "已响应"
        code in 300..399 -> "重定向"
        code == 401 -> "需要认证"
        code == 403 -> "拒绝请求"
        code == 429 -> "请求限流"
        code in 400..499 -> "请求受限"
        code >= 500 -> "服务异常"
        else -> "连接失败"
    }
    fun summary() = JSONObject().put("code",code).put("ms",ms).put("state",state())
    fun json() = if (code in 200..299) runCatching { JSONObject(body) }.getOrNull() else null
}

internal object Evidence {
    private fun text(v: String) = v.replace(Regex("[\\p{Cc}\\p{Cf}]"), " ").trim().take(100)
    fun parse(source: String, target: String, result: HttpResult): JSONObject {
        val out = result.summary().put("time", System.currentTimeMillis())
        fun fail(reason: String = "返回格式异常") = out.put("state",reason).put("ok",false)
        val data = result.json() ?: return fail(if (result.code in 200..299) "无法解析" else result.state())
        fun putText(key: String, value: String) { text(value).takeIf { it.isNotBlank() }?.let { out.put(key,it) } }
        fun flags(fields: JSONObject, vararg names: String) {
            for (name in names) fields.flag(name)?.let { out.put(name.removePrefix("is_"),it) }
        }
        when (source) {
            "proxy" -> {
                if (data.str("status") !in listOf("ok","warning")) return fail("查询受限")
                val key = data.keys().asSequence().firstOrNull { Address.public(it) == target } ?: return fail("地址不匹配")
                val host = data.optJSONObject(key) ?: return fail()
                val net = host.child("network")
                val loc = host.child("location")
                putText("country", country(loc.str("country_code",loc.str("isocode")),loc.str("country_name",loc.str("country"))))
                putText("city",loc.str("city_name",loc.str("city")))
                putText("asn",net.str("asn"))
                putText("org",net.str("provider",net.str("organisation")))
                putText("type",net.str("type"))
                flags(host.child("detections"),"vpn","proxy","hosting","tor","compromised","scraper")
                // Current v3 payloads nest risk under detections. Older documented examples have it at the top.
                (host.child("detections").percent("risk") ?: host.percent("risk"))?.let { out.put("risk",it) }
                host.optJSONObject("attack_history")?.let { log ->
                    val values = log.keys().asSequence().map { log.number(it) }.toList()
                    if (values.all { it != null && it >= 0 }) out.put("attacks",values.filterNotNull().sumOf { it.toLong() })
                }
                if (out.isNull("risk") && out.isNull("org") && out.isNull("vpn")) return fail()
                if (data.str("status") == "warning") out.put("warning",true)
            }
            "ipapi" -> {
                if (data.has("error") && !data.isNull("error")) return fail("接口报错")
                if (Address.public(data.str("ip")) != target) return fail("地址不匹配")
                val loc = data.optJSONObject("location") ?: data
                putText("country", country(loc.str("country_code"),loc.str("country")))
                putText("city",loc.str("city"))
                val asn = data.optJSONObject("asn")?.str("asn") ?: data.str("asn").substringBefore(' ')
                putText("asn",if (asn.all { it.isDigit() } && asn.isNotEmpty()) "AS$asn" else asn)
                putText("org",data.optJSONObject("company")?.str("name") ?: data.str("company"))
                flags(data,"is_datacenter","is_vpn","is_proxy","is_tor","is_abuser","is_mobile")
                if (out.isNull("org") && out.isNull("country") && out.isNull("abuser") && out.isNull("asn")) return fail()
            }
            "abuse" -> {
                val body = data.optJSONObject("data") ?: return fail()
                if (Address.public(body.str("ipAddress")) != target) return fail("地址不匹配")
                out.put("abuse",body.percent("abuseConfidenceScore") ?: return fail())
                body.number("totalReports")?.takeIf { it >= 0 }?.let { out.put("reports",it) }
                putText("last", body.str("lastReportedAt").take(10))
                putText("usage",body.str("usageType"))
            }
            else -> return fail()
        }
        return out.put("ok",true).put("state",when {
            source == "proxy" && out.isNull("risk") -> "未返回风险分"
            out.optBoolean("warning") -> "来源提示配额或配置异常"
            source == "ipapi" && out.isNull("abuser") -> "仅归属信息"
            else -> "已获取"
        })
    }
    private fun country(code: String, fallback: String) =
        if (code.length == 2) Locale("",code.uppercase(Locale.ROOT)).getDisplayCountry(Locale.SIMPLIFIED_CHINESE).ifBlank { fallback }
        else fallback
}

internal object Quality {
    fun samples(times: List<Long>): JSONObject {
        val data = JSONObject().put("samples",JSONArray(times))
        val good = times.filter { it >= 0 }.sorted()
        if (good.isEmpty()) return data
        val middle = good.size / 2
        data.put("latency",(good[middle] + good[(good.size-1)/2]) / 2)
        val differences = times.zipWithNext().filter { it.first >= 0 && it.second >= 0 }.map { abs(it.second - it.first) }
        if (differences.isNotEmpty()) data.put("jitter",differences.average().roundToInt())
        return data
    }
    fun ping(log: String): JSONObject {
        val out = JSONObject()
        val m = Regex("""(\d+) packets transmitted,\s*(\d+)(?: packets)? received""").find(log) ?: return out
        val sent = m.groupValues[1].toIntOrNull() ?: return out
        val received = m.groupValues[2].toIntOrNull() ?: return out
        if (sent !in 1..6 || received !in 0..sent) return out
        out.put("sent",sent).put("received",received)
        if (received > 0) out.put("loss",((sent-received)*100.0/sent).roundToInt())
        return out
    }
}

// These are observations on one app's default network. Matching direct DNS can also mean shared DNS.
internal object Review {
    fun matches(d: JSONObject, direct: JSONObject?): List<String> {
        if (!d.valid() || d.flag("vpn") != true || direct == null || direct.flag("vpn") != false || !direct.valid()) return emptyList()
        return listOf("ipv4" to "IPv4", "ipv6" to "IPv6", "resolver" to "DNS").mapNotNull { (key,name) ->
            if (d.str(key).isNotBlank() && d.str(key) == direct.str(key)) name else null
        }
    }
    fun changed(old: JSONObject?, d: JSONObject): Boolean {
        if (!d.valid() || old == null || !old.valid()) return false
        return listOf("ipv4","ipv6").any { k -> old.str(k).isNotBlank() && d.str(k).isNotBlank() && old.str(k) != d.str(k) }
    }
    fun abuse(d: JSONObject): Boolean =
        d.valid() && (d.child("ipapi").flag("abuser") == true || (d.child("abuse").percent("abuse") ?: 0) >= 50 ||
            d.child("proxy").flag("compromised") == true || d.child("proxy").optLong("attacks") > 0)
    fun risk(d: JSONObject) = d.child("proxy").percent("risk")?.takeIf { d.valid() }
    fun reputation(d: JSONObject) = Score.reputation(d.child("abuse").percent("abuse"),d.child("ipapi").flag("abuser"))?.takeIf { d.valid() }
    fun title(d: JSONObject) = Assessment(d).headline
    // Record exactly which tests could be compared, without copying direct addresses into history.
    fun compare(d: JSONObject, direct: JSONObject?) {
        d.put("matches",matches(d,direct).joinToString("、"))
        val available = direct?.takeIf { it.valid() && it.flag("vpn") == false }
        d.put("hasReference",available != null)
        if (available == null || !d.valid() || d.flag("vpn") != true) return
        d.put("referenceAt",available.optLong("time"))
        val fields = listOf("ipv4" to "IPv4", "ipv6" to "IPv6", "resolver" to "DNS")
        d.put("compared",fields.mapNotNull { (k,name) ->
            name.takeIf { available.str(k).isNotBlank() && d.str(k).isNotBlank() }
        }.joinToString("、"))
    }
}
