package com.jingwang.ip

import android.content.Context
import android.net.*
import android.os.Build
import android.os.SystemClock
import org.json.JSONObject
import java.net.*
import java.util.concurrent.*
import javax.net.ssl.SSLException

internal data class Link(val network: Network?, val vpn: Boolean?, val kind: String, val props: LinkProperties?) {
    val signature get() = listOf(network, vpn, props?.dnsServers, props?.interfaceName,props?.httpProxy).joinToString("|")
    fun record(): JSONObject {
        val o = JSONObject().put("time",System.currentTimeMillis()).put("vpn",vpn).put("kind",kind)
        val p = props ?: return o
        o.put("dns",p.dnsServers.mapNotNull { it.hostAddress }.joinToString("\n"))
        o.put("iface",p.interfaceName)
        if (Build.VERSION.SDK_INT >= 28) o.put("privateDns", when {
            !p.isPrivateDnsActive -> "未启用"
            p.privateDnsServerName != null -> p.privateDnsServerName
            else -> "已启用"
        })
        val proxy = p.httpProxy
        o.put("httpProxy",when {
            proxy == null -> "未配置"
            proxy.host.isNullOrBlank() -> "自动配置 PAC"
            else -> "${proxy.host}:${proxy.port}"
        })
        o.put("routes",p.routes.size)
        val defaults = p.routes.filter { it.isDefaultRoute }.map {
            if (it.destination.address is Inet6Address) "IPv6" else "IPv4"
        }.distinct()
        o.put("routesDefault",defaults.joinToString("、").ifBlank { "无可见默认路由" })
        return o
    }
    companion object {
        fun read(ctx: Context): Link {
            val cm = ctx.getSystemService(ConnectivityManager::class.java)
            val net = cm.activeNetwork
            val caps = cm.getNetworkCapabilities(net)
            val vpn = caps?.hasTransport(NetworkCapabilities.TRANSPORT_VPN)
            val name = when {
                net == null -> "网络未连接"
                caps == null -> "网络识别中"
                vpn == true -> "VPN 已连接"
                caps.hasTransport(NetworkCapabilities.TRANSPORT_WIFI) -> "Wi-Fi"
                caps.hasTransport(NetworkCapabilities.TRANSPORT_CELLULAR) -> "移动网络"
                else -> "其他网络"
            }
            return Link(net,vpn,name,cm.getLinkProperties(net))
        }
    }
}

private object Cache {
    private data class Entry(val at: Long, val ttl: Long, val report: String)
    private val entries = LinkedHashMap<String,Entry>()
    @Synchronized fun clear() = entries.clear()
    @Synchronized fun get(key: String): JSONObject? = entries[key]?.takeIf {
        SystemClock.elapsedRealtime()-it.at in 0 until it.ttl
    }?.let { JSONObject(it.report).put("cached",true) }
    @Synchronized fun put(key: String, minutes: Int, data: JSONObject) {
        if (!data.optBoolean("ok") || key.startsWith("proxy/") && data.isNull("risk")) return
        if (entries.size >= 12) entries.remove(entries.keys.first())
        entries[key] = Entry(SystemClock.elapsedRealtime(),minutes*60000L,data.toString())
    }
}

// Each scan owns its connections and a bounded pool. A lost Android network is never replaced mid-request.
internal class Probe(private val ctx: Context, private val link: Link, private val deep: Boolean) {
    private val pool = Executors.newFixedThreadPool(9)
    private val live = ConcurrentHashMap.newKeySet<HttpURLConnection>()
    @Volatile private var cancelled = false
    @Volatile private var ping: Process? = null
    private val prefs = ctx.options
    private val revision = prefs.getLong("revision",0)
    private val network get() = checkNotNull(link.network)
    fun cancel() {
        cancelled = true
        pool.shutdownNow()
        ping?.destroyForcibly()
        // Some devices block in disconnect, so it must never run on the main thread.
        if (live.isNotEmpty()) Thread { live.forEach { runCatching { it.disconnect() } } }.start()
    }
    private fun allowed() = !cancelled && !Thread.currentThread().isInterrupted && prefs.getBoolean("consent2",false)
    private fun get(url: String, read: Boolean = true, headers: Map<String,String> = emptyMap()): HttpResult {
        val start = SystemClock.elapsedRealtime()
        fun elapsed() = SystemClock.elapsedRealtime()-start
        if (!allowed()) return HttpResult(0,error="已停止")
        var opened: HttpURLConnection? = null
        return try {
            val c = network.openConnection(URL(url)) as HttpURLConnection
            opened = c
            live.add(c)
            c.connectTimeout = 3800
            c.readTimeout = 3600
            c.instanceFollowRedirects = false
            c.useCaches = false
            c.setRequestProperty("User-Agent","JingWangIP/0.2.1 (Android; network diagnostics)")
            headers.forEach { (k,v) -> c.setRequestProperty(k,v) }
            if (!allowed()) return HttpResult(0,error="已停止")
            val code = c.responseCode
            val body = if (read && code in 200..299) c.inputStream.bufferedReader().use { input ->
                val buf = CharArray(2048)
                val result = StringBuilder()
                while (allowed() && result.length <= 65536 && elapsed() < 7800) {
                    val n = input.read(buf)
                    if (n < 0) break
                    result.append(buf,0,n)
                }
                result.toString()
            } else ""
            HttpResult(code,body,elapsed())
        } catch (e: Exception) {
            HttpResult(0,ms=elapsed(),error=when(e) {
                is SocketTimeoutException -> "请求超时"
                is UnknownHostException -> "解析失败"
                is SSLException -> "TLS 失败"
                else -> "连接失败"
            })
        } finally {
            opened?.let { live.remove(it); runCatching { it.disconnect() } }
        }
    }
    private fun provider(source: String, ip: String): JSONObject {
        val id = "$source/$ip/$revision"
        if (!deep) Cache.get(id)?.let { return it }
        val secret = if (source == "proxy") "" else runCatching { Secrets.read(prefs,source) }
            .getOrElse { return JSONObject().put("state","密钥读取失败，请重新保存") }
        val encoded = URLEncoder.encode(ip,"UTF-8")
        val r = when (source) {
            "proxy" -> get("https://proxycheck.io/v3/$ip")
            "ipapi" -> get("https://api.ipapi.is/?q=$encoded",headers=if (secret.isEmpty()) emptyMap() else mapOf("Authorization" to "Bearer $secret"))
            else -> if (secret.isBlank()) return JSONObject().put("state","未配置密钥")
                else get("https://api.abuseipdb.com/api/v2/check?ipAddress=$encoded&maxAgeInDays=90",
                    headers=mapOf("Key" to secret, "Accept" to "application/json"))
        }
        val info = Evidence.parse(source,ip,r)
        val minutes = when {
            source == "ipapi" && secret.isBlank() -> 120
            source == "proxy" -> 30
            else -> 30
        }
        if (allowed()) Cache.put(id,minutes,info)
        return info
    }
    private fun icmp(): JSONObject {
        if (!allowed() || !deep || !prefs.getBoolean("ping",true)) return JSONObject()
        // A single fixed public endpoint. No user input or shell interpolation.
        val p = ProcessBuilder("/system/bin/ping","-c","4","-W","1","-w","6","1.1.1.1").redirectErrorStream(true).start()
        ping = p
        return try {
            if (!allowed() || !p.waitFor(7,TimeUnit.SECONDS)) JSONObject()
            else Quality.ping(p.inputStream.bufferedReader().use { it.readText() })
        } finally { p.destroyForcibly(); ping = null }
    }
    private fun resolver(): String {
        if (!allowed() || !prefs.getBoolean("dnsProbe",true)) return ""
        return network.getAllByName("whoami.akamai.net").firstNotNullOfOrNull {
            it.hostAddress?.let { raw -> Address.public(raw,4) }
        }.orEmpty()
    }
    private fun <T> await(f: Future<T>, until: Long, fallback: T): T = try {
        f.get((until-SystemClock.elapsedRealtime()).coerceAtLeast(0),TimeUnit.MILLISECONDS)
    } catch (e: Exception) {
        f.cancel(true)
        if (e is InterruptedException) throw e
        fallback
    }

    fun run(stage: (String) -> Unit): JSONObject {
        val out = link.record().put("manual",deep)
            .put("dnsEnabled",prefs.getBoolean("dnsProbe",true))
            .put("pingEnabled",prefs.getBoolean("ping",true))
            .put("sitesEnabled",prefs.getBoolean("sites",true))
        if (link.network == null) return out.put("error","当前无网络")
        val until = SystemClock.elapsedRealtime()+14500
        val first = until-7000
        fun <T> async(call: () -> T): Future<T> = pool.submit(Callable { call() })
        val timeout = HttpResult(0,error="请求超时")
        val v4 = "https://api.ipify.org"
        val v6 = "https://api6.ipify.org"
        val a = async { get(v4) }
        val b = async { get(v6) }
        val dnsEnabled = out.optBoolean("dnsEnabled")
        val dns = async {
            try {
                val address = resolver()
                address to when {
                    !dnsEnabled -> "采样已关闭"
                    address.isBlank() -> "未返回公网解析器地址"
                    else -> "已采样"
                }
            } catch (_: UnknownHostException) {
                "" to "域名解析失败"
            } catch (_: Exception) {
                "" to "采样未完成"
            }
        }
        val pingJob = async { icmp() }
        val checkJobs = if (prefs.getBoolean("sites",true))
            sites.mapValues { (_,host) -> async { get("https://$host/",read=false) } } else emptyMap()
        val r4 = await(a,first,timeout)
        val r6 = await(b,first,timeout)
        fun valid(r: HttpResult, family: Int) = if (r.code in 200..299) Address.public(r.body,family) else null
        val initial4 = valid(r4,4)
        val initial6 = valid(r6,6)
        val backup = if (initial4 == null && initial6 == null && link.signature == Link.read(ctx).signature)
            await(async { get("https://api.ipapi.is/") },minOf(until,SystemClock.elapsedRealtime()+4000),timeout) else null
        val fallback = backup?.json()?.str("ip")?.let { Address.public(it) }
        val ip4 = initial4 ?: fallback?.takeIf { '.' in it }
        val ip6 = initial6 ?: fallback?.takeIf { ':' in it }
        val ip = ip4 ?: ip6
        if (ip != null) out.put("ipSource",if (fallback == null) "ipify" else "ipapi.is 备用")
        out.put("ipv4",ip4).put("ipv6",ip6).put("ip",ip)
        out.put("v4state",if (ip4 == null && r4.code == 200) "返回无效" else r4.state())
        out.put("v6state",if (ip6 == null && r6.code == 200) "返回无效" else r6.state())
        stage(if (ip != null) "核对风险与出口" else "汇总连通性")
        if (link.signature != Link.read(ctx).signature) return out.put("error","网络已切换")
        val info = if (ip != null) listOf("proxy","ipapi","abuse").associateWith { source ->
            async {
                if (source=="ipapi" && fallback!=null && !prefs.contains("secret_ipapi"))
                    Evidence.parse(source,ip,backup)
                else provider(source,ip)
            }
        } else emptyMap()
        val more = if (ip != null && deep && fallback == null) async {
            val family = if (ip4 != null) 4 else 6
            List(2) {
                val r = get(if (family == 4) v4 else v6)
                valid(r,family) to r.ms
            }
        } else null
        val checks = JSONObject()
        checkJobs.forEach { (name,f) -> checks.put(name,await(f,until,timeout).summary()) }
        val (resolverIp, resolverState) = await(dns,until,"" to "采样超时")
        out.put("checks",checks).put("resolver",resolverIp).put("resolverState",resolverState)
            .put("icmp",await(pingJob,until,JSONObject()))
        val extra = more?.let { await(it,until,listOf(null to -1L,null to -1L)) }.orEmpty()
        val samples = if (ip != null) listOf(backup?.ms ?: (if (ip4 != null) r4.ms else r6.ms)) + extra.map { if (it.first == ip) it.second else -1L } else emptyList()
        out.put("quality",Quality.samples(samples))
        info.forEach { (name,f) -> out.put(name,await(f,until,JSONObject().put("state","请求超时"))) }
        val error = when {
            link.signature != Link.read(ctx).signature -> "网络已切换"
            ip == null -> "未测得出口"
            extra.any { it.first != null && it.first != ip } -> "出口不稳定"
            else -> ""
        }
        if (error.isNotEmpty()) {
            for (k in info.keys) out.remove(k)
            out.put("error",error)
        }
        return out.put("time",System.currentTimeMillis()).put("stable",error.isBlank())
    }
    companion object { fun clearCache() = Cache.clear() }
}
