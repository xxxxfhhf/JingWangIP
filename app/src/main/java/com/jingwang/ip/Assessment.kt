package com.jingwang.ip

import org.json.JSONObject
import java.util.Locale

internal enum class Tone { CLEAR, NOTICE, ALERT, UNKNOWN }
internal data class Finding(val title: String, val explanation: String, val next: String, val tone: Tone)

/** Interpret the stored evidence, independent of today's settings or network.
 * Provider risk, direct-path comparisons, and timings never contribute to a common score.
 */
internal class Assessment(private val d: JSONObject) {
    private val p = d.child("proxy")
    private val a = d.child("ipapi")
    private val b = d.child("abuse")
    private val q = d.child("quality")
    private val ping = d.child("icmp")
    private val tests = d.child("checks")
    val score = Review.risk(d)
    private val matches = d.str("matches").split('、').filter(String::isNotBlank).toSet()
    private val compared = d.str("compared").split('、').filter(String::isNotBlank).toSet() + matches
    private val directMatch = listOf("IPv4","IPv6").filter { it in matches }
    private val hasIpComparison = compared.any { it == "IPv4" || it == "IPv6" }
    private val hostFlag = p.flag("hosting") == true || p.str("type").equals("Hosting",true)
    private val manual = d.optBoolean("manual")
    val dnsState = when {
        d.str("resolver").isNotBlank() -> "已采样"
        d.flag("dnsEnabled") == false -> "采样已关闭"
        else -> d.str("resolverState","未测得")
    }
    val checkedSites = sites.keys.filter { tests.optJSONObject(it) != null }
    val okCount = checkedSites.count { tests.child(it).optInt("code") in 200..299 }
    val siteSummary = if (checkedSites.isEmpty()) {
        if (d.flag("sitesEnabled")==false) "检测已关闭" else "未检测"
    } else "$okCount / ${checkedSites.size} 正常响应"
    val siteNote: String get() {
        val others = checkedSites.mapNotNull { name ->
            val check = tests.child(name)
            val code = check.optInt("code")
            if (code in 200..299) return@mapNotNull null
            val status = when {
                code in 300..399 -> "跳转"
                code == 403 -> "拒绝网页请求"
                code == 429 -> "限流"
                code > 0 -> "HTTP $code"
                else -> check.str("state","未收到响应")
            }
            "$name $status"
        }
        return when {
            checkedSites.isEmpty() -> "没有本次网页样本"
            others.isEmpty() -> "所测首页均直接响应，未验证登录"
            else -> others.joinToString("，")
        }
    }

    val scoreExplanation: String get() = when {
        score == null -> "没有有效风险分，不能按零风险处理。"
        score == 33 && hostFlag -> "出口被识别为机房网络。这类地址即使没有攻击记录，基础分也可能是 33。"
        score == 33 -> "33 分恰好也是机房地址的基础分，但这次没有对应的机房标记。仅凭分数无法确认 IP 类型或滥用情况。"
        score == 50 && p.flag("vpn") == true -> "50 分与该来源的 VPN 类型基础分一致，不能直接推断有滥用。"
        score >= 76 -> "来源给出较高风险值。网络类型和近期活动都可能影响分数。"
        score >= 26 -> "分数受网络类型和历史活动影响，需结合下方的举报和异常活动判断。"
        else -> "该来源给出的风险值较低。其他来源可能还有未覆盖的记录。"
    }
    val abuseNote: String get() {
        if (!d.valid()) return "尚无有效出口样本"
        val reports = b.number("reports")
        return when {
            p.flag("compromised")==true -> "ProxyCheck 标记该 IP 疑似被入侵"
            a.flag("abuser")==true -> "ipapi.is 标记该 IP 近期有滥用"
            p.optLong("attacks")>0 -> "来源记录了 ${p.optLong("attacks")} 次异常活动"
            (b.percent("abuse") ?: 0)>=50 -> "AbuseIPDB 滥用置信度 ${b.percent("abuse")} / 100"
            reports!=null && reports>0 -> "近 90 天有 $reports 次举报，需结合举报内容判断"
            (b.percent("abuse") ?: 0)>0 -> "AbuseIPDB 返回非零滥用置信度"
            reports==0 && a.flag("abuser")==false -> "近 90 天零举报，ipapi.is 未标记近期滥用"
            reports==0 -> "近 90 天零举报，近期滥用标记未知"
            a.flag("abuser")==false -> "未见近期滥用标记，90 天举报未知"
            else -> "近期滥用标记和 90 天举报均未知"
        }
    }
    val integrity: Finding by lazy {
        val follow = "点开风险依据，核对异常活动、近期滥用和举报记录。"
        val missing = "可在设置中补充 ipapi.is 和 AbuseIPDB 密钥，再点重新检测。"
        val n = score
        when {
            d.length()==0 -> Finding("等待检测","尚未检测","请先检测。",Tone.UNKNOWN)
            !d.valid() -> Finding("纯净度未知","未取得稳定的公网出口","检查网络后重新检测。",Tone.UNKNOWN)
            Review.abuse(d) -> Finding("发现风险信号",abuseNote,"共享出口的记录可能来自其他用户。$follow",Tone.ALERT)
            n!=null && n>=76 -> Finding("IP 风险较高","ProxyCheck $n 分，需核对风险来源",follow,Tone.ALERT)
            (b.number("reports") ?: 0)>0 || (b.percent("abuse") ?: 0)>0 ->
                Finding("有滥用线索",abuseNote,"举报本身不能证明当前使用者有问题。$follow",Tone.NOTICE)
            n==33 && hostFlag -> Finding("有机房特征","机房网络的基础风险分为 33 分",
                if (b.isNull("reports") || a.isNull("abuser")) missing else "无需仅因机房标记判定该出口存在滥用。",Tone.NOTICE)
            n==33 -> Finding("出口信誉待核实","风险 33 分，未确认是否属于机房",if (b.isNull("reports")) missing else follow,Tone.NOTICE)
            n!=null && n>=26 -> Finding(when {
                p.flag("vpn")==true -> "带 VPN 标记"
                p.flag("proxy")==true -> "带代理标记"
                hostFlag -> "有机房特征"
                else -> "出口信誉待核实"
            },"风险 $n 分，类型会影响评分",if (b.isNull("reports")) missing else follow,Tone.NOTICE)
            n!=null && b.number("reports")==0 && a.flag("abuser")==false ->
                Finding("未见滥用迹象","风险 $n 分，近 90 天零举报","结论仅限可查来源和本次出口。",Tone.CLEAR)
            n!=null -> Finding("已知风险较低","风险 $n 分，滥用数据不全",missing,Tone.UNKNOWN)
            else -> Finding("风险分缺失",p.str("state","未获取 ProxyCheck 结果"),"可查看已返回的其他来源，稍后再测。",Tone.UNKNOWN)
        }
    }

    fun comparison(name:String):String {
        if (!d.valid() || d.flag("vpn")!=true) return "未对照"
        if (name in matches) return "与直连相同"
        if (name in compared) return "与直连不同"
        if (name=="DNS" && d.str("resolver").isEmpty()) return dnsState
        if (name!="DNS" && d.str(name.lowercase(Locale.ROOT)).isEmpty()) return "本次未测得"
        return when(d.flag("hasReference")) {
            true -> "参照缺这一项"
            false -> "未设直连参照"
            null -> "旧记录未注明"
        }
    }
    val protection: Finding by lazy {
        val baseline = "如方便，可在确认直连时手动检测并保存参照，再连接 VPN 复测。"
        val recheck = "检查本应用是否被 VPN 分流，确认当前线路后再测。"
        val noDns = d.str("resolver").isBlank()
        val tlsFailed = checkedSites.count { tests.child(it).str("state") == "TLS 失败" }
        when {
            d.flag("vpn")==false -> Finding("未识别到 VPN","本应用的默认网络未标记为 VPN",baseline,Tone.NOTICE)
            d.flag("vpn")==null || !d.valid() -> Finding("安全性未知","缺少有效网络或出口样本","待网络稳定后重新检测。",Tone.UNKNOWN)
            directMatch.isNotEmpty() -> Finding("出口与直连相同",directMatch.joinToString("、")+" 地址与直连参照重合","可能存在分流或共用出口。$recheck",Tone.ALERT)
            tlsFailed>0 -> Finding("加密连接需检查","$tlsFailed 个站点未完成 TLS 握手","核对系统时间和网络后重试。握手失败不能单独证明流量被拦截。",Tone.NOTICE)
            "DNS" in matches -> Finding("DNS 与直连相同","共享解析器也会出现相同地址","检查 VPN 和私人 DNS 配置。单项重合不能确证泄漏。",Tone.NOTICE)
            noDns -> Finding("安全性待核实","VPN 已连接，DNS $dnsState",
                if(d.flag("dnsEnabled")==false) "在设置中启用 DNS 出口采样后复测。" else "稍后手动复测 DNS。未测得解析器不能证明泄漏。",Tone.UNKNOWN)
            !hasIpComparison -> Finding("缺少出口对照","VPN 已连接，无法核对直连出口",baseline,Tone.UNKNOWN)
            "DNS" !in compared -> Finding("仅核对了 IP","出口与直连不同，DNS 缺少参照",baseline,Tone.UNKNOWN)
            "IPv6" !in compared || "IPv4" !in compared -> Finding("部分对照通过",
                (if ("IPv6" !in compared) "IPv6" else "IPv4")+" 未能对照，已测项未重合","只核对了本次有样本的项目，无法排除其他路径。",Tone.UNKNOWN)
            else -> Finding("对照未见重合","IPv4、IPv6 和 DNS 均与直连不同","只说明本次样本不同，无法证明所有流量都走 VPN。",Tone.CLEAR)
        }
    }
    val performance: Finding by lazy {
        val ms=q.number("latency")?.takeIf { it>=0 }
        val samples=q.optJSONArray("samples")
        val count=if(samples==null) 0 else (0 until samples.length()).count { samples.optLong(it,-1)>=0 }
        val extra=if(count<=1) "只有一次有效响应，暂时看不出稳定性。" else "请结合多次记录判断是否持续。"
        val timing=if(ms==null) "" else (if(count<=1)"本次响应" else "响应中位数")+
            if(ms>=1000) String.format(Locale.CHINA,"约 %.2f 秒",ms/1000.0) else " $ms 毫秒"
        when {
            !d.valid() || ms==null -> Finding("质量未知","缺少有效的响应耗时","待网络稳定后重新检测。",Tone.UNKNOWN)
            (ping.percent("loss") ?: 0)>0 -> Finding("部分未回包","${ping.optInt("sent")} 次 Ping 收到 ${ping.optInt("received")} 次响应","样本较少，请手动复测。",Tone.NOTICE)
            ms>=1000 -> Finding("本次响应偏慢",timing,extra+" 手动检测可尝试获取波动和丢包。",Tone.NOTICE)
            (q.number("jitter") ?: 0)>=200 -> Finding("响应波动较大",timing+"，耗时波动 ${q.number("jitter")} 毫秒",extra,Tone.NOTICE)
            count>1 && samples!=null && count<samples.length() -> Finding("采样不完整",timing,extra,Tone.UNKNOWN)
            count<2 -> Finding("稳定性待测",timing,extra+" 请手动复测。",Tone.UNKNOWN)
            else -> Finding("本次响应正常",timing,"只反映出口查询服务的响应，无法据此判断下载带宽。",Tone.CLEAR)
        }
    }
    val headline: String get() = when {
        d.length()==0 -> "准备检测"
        !d.valid() -> d.str("error","未测得出口")
        protection.tone==Tone.ALERT -> protection.title
        integrity.tone==Tone.ALERT -> integrity.title
        d.optBoolean("changed") -> "出口已变化"
        d.flag("vpn")!=true -> protection.title
        else -> integrity.title
    }
    val summary: String get() = when {
        !d.valid() -> if(d.str("error")=="出口不稳定") "多次采样返回不同 IP，请复测" else "检查网络连接后重新检测"
        protection.tone==Tone.ALERT -> "请检查 VPN 分流设置并复测"
        integrity.tone==Tone.ALERT -> integrity.explanation
        d.optBoolean("changed") -> "已按本次出口重新评估"
        d.flag("vpn")!=true -> "仅评价当前网络的公网出口"
        else -> integrity.explanation
    }
}
