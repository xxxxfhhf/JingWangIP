package com.jingwang.ip

import android.view.Gravity
import android.widget.LinearLayout
import org.json.JSONObject

private fun JSONObject.yesNo(key:String, other:JSONObject=JSONObject(),otherKey:String=key):String {
    val a=flag(key)
    val b=other.flag(otherKey)
    return when {
        a!=null && b!=null && a!=b -> "来源不一致"
        a==true || b==true -> "是"
        a==false || b==false -> "否"
        else -> "未知"
    }
}
private fun MainActivity.sourceStatus(data:JSONObject):String {
    val status=data.str("state","未查询")
    val code=data.optInt("code")
    return status + (if(code>0 && code!=200) " · $code" else "") +
        if (data.optBoolean("cached")) "\n缓存于 ${stamp(data.optLong("time"))}" else ""
}

internal fun MainActivity.diagnostics(page:LinearLayout,d:JSONObject,archive:Boolean) = with(page) {
    val empty=d.length()==0
    val raw=if (empty) Link.read(this@diagnostics).record() else d
    val p=d.child("proxy")
    val a=d.child("ipapi")
    val b=d.child("abuse")
    val r=Review.risk(d)
    val report=Assessment(d)
    if (empty) {
        val intro=group(3)
        intro.line("还没有检测记录",18,ink,true,12)
        intro.note("下方是手机当前可见的网络配置。检测后可查看 IP 风险、DNS 出口和各平台响应。")
        intro.place(action(if(Session.running)"查看检测进度" else "开始检测",R.drawable.ic_scan) {
            navigate(0)
            if(!Session.running) runTest(false)
        },top=13)
        intro.line("",4)
    } else {
        val overview=group(3)
        overview.line(if(archive) "当时的检测结果" else "最近一次检测",17,ink,true,9)
        overview.line(stamp(d.optLong("time"),true)+"  ·  "+if(d.optBoolean("manual"))"手动检测" else "自动监控",13,sub,top=4)
        overview.datum("检测网络",d.str("kind","未知"))
        if(!d.valid()) overview.line(report.headline,14,gold,true,4)
        if(!archive && !Session.running) place(action("重新检测",R.drawable.ic_scan) { navigate(0);runTest(false) },top=10)
        heading("IP 纯净度")
        getChildAt(childCount-1).tag="integrity"
        val ip=group(10)
        ip.line(report.integrity.title,18,report.integrity.tone.color(),true,9)
        ip.datum("IP 风险分",r?.let { "$it / 100 · 越低越好" } ?: "数据不足")
        ip.line(report.scoreExplanation,14,ink,top=4)
        ip.note("风险分来自 ProxyCheck，不能换算成纯净度百分比或封号概率。")
        ip.line(report.abuseNote,14,report.integrity.tone.color(),true,10)
        ip.note(report.integrity.next)
        ip.line("",5)
        heading("连接安全")
        getChildAt(childCount-1).tag="safety"
        val security=group(10)
        security.line(report.protection.title,18,report.protection.tone.color(),true,10)
        security.line(report.protection.explanation,14,ink,top=5)
        security.note(report.protection.next)
        if(d.flag("vpn")==true && d.valid()) {
            if(d.optLong("referenceAt")>0) security.datum("参照时间",stamp(d.optLong("referenceAt")))
            for (name in listOf("IPv4","IPv6","DNS")) {
                val result=report.comparison(name)
                security.datum(name,result,when(result) {
                    "与直连相同" -> if(name=="DNS") gold else red
                    "与直连不同" -> teal
                    else -> sub
                })
            }
        }
        if (d.valid() && d.flag("vpn")==true && d.flag("hasReference")!=true &&
            d.str("resolver").isBlank() && d.str("matches").isBlank()) {
            security.note("可先停止监控，在确认直连时手动检测并保存参照。重新连上 VPN 后点重新检测。")
        }
        security.note("这里只检查本应用的网络路径。无法确认 VPN 服务商是否记录流量、隧道加密强度或其他应用的线路。")
        if(!archive && d.valid() && d.flag("vpn")==false) {
            security.place(action("保存本次直连参照",R.drawable.ic_route) { saveDirect(d) },top=12)
        }
        security.line("",5)
        heading("公网出口")
        val exit=group(10)
        fun addIp(label:String,key:String,state:String) {
            val ip=d.str(key)
            val copy:(()->Unit)?=if(ip.isBlank() || hidden)null else ({ copyIp(ip) })
            exit.datum(label,address(ip,d.str(state,"未测得")),if(ip.isBlank())sub else ink,copy)
        }
        addIp("IPv4","ipv4","v4state")
        addIp("IPv6","ipv6","v6state")
        exit.separator()
        exit.datum("出口来源",d.str("ipSource","无可用来源"))
        exit.datum("情报对应",when { !d.valid() -> "无有效样本"; d.str("ipv4").isNotBlank() -> "IPv4"; else -> "IPv6" })
        exit.datum("归属地",d.location().ifBlank { "未知" })
        exit.datum("网络与机构",d.organization().ifBlank { "未知" })
        exit.datum("网络类型",when(val t=p.str("type",b.str("usage"))) {
            "Hosting" -> "托管 / 数据中心"
            "Business" -> "企业网络"
            "Residential" -> "住宅网络"
            "Wireless" -> "移动 / 无线网络"
            "" -> "未知"
            else -> t
        })
        if (d.optBoolean("changed")) note("与上次有效记录相比，至少一个同协议出口发生变化。")
        heading("风险依据")
        getChildAt(childCount-1).tag="risks"
        val flags=group(10)
        flags.datum("双源信誉",d.reputationLine() ?: "数据不足")
        flags.datum("近期滥用",a.yesNo("abuser"),if(a.flag("abuser")==true)red else ink)
        flags.datum("滥用置信度",b.percent("abuse")?.let { "$it / 100" } ?: "未知")
        flags.datum("90 天举报",b.number("reports")?.let { "$it 次" } ?: "未知")
        if(b.str("last").isNotEmpty()) flags.datum("最近举报",b.str("last"))
        flags.datum("异常活动",p.number("attacks")?.let { "$it 次" } ?: "未知")
        flags.datum("疑似被入侵",p.yesNo("compromised"))
        flags.separator()
        flags.datum("VPN 标记",p.yesNo("vpn",a))
        flags.datum("机房标记",p.yesNo("hosting",a,"datacenter"))
        flags.datum("代理标记",p.yesNo("proxy",a))
        flags.datum("Tor 标记",p.yesNo("tor",a))
        note("双源信誉越高越好。以反向滥用置信度占 60%、未被标记滥用占 40% 估算，两项缺一不评分。")
        note("异常活动取自 ProxyCheck 的 IP 历史汇总，举报来自 AbuseIPDB。共享地址的记录无法归因到某个人。VPN 标记与手机的连接状态是两项独立信息。")
        heading("数据来源",if(archive)"" else "配置密钥",if(archive) null else ({navigate(3)}))
        val sources=group(10)
        sources.datum("ProxyCheck",sourceStatus(p))
        sources.datum("ipapi.is",sourceStatus(a))
        sources.datum("AbuseIPDB",sourceStatus(b))
        note("遇到限流请稍后复测。可选密钥用于补充滥用标记和举报，未返回的项目会保留为未知。")
    }
    heading(if(empty)"当前系统网络" else "DNS 与路由")
    getChildAt(childCount-1).tag="dns"
    val net=group(10)
    net.datum("默认网络",raw.str("kind","未知"))
    net.datum("网络接口",raw.str("iface","未知"))
    net.datum("系统代理",if(hidden && raw.str("httpProxy")!="未配置") "已隐藏" else raw.str("httpProxy","未知"))
    net.datum("默认路由",raw.str("routesDefault","未知"))
    net.datum("可见路由数",raw.number("routes")?.toString() ?: "未知")
    net.separator()
    net.datum("系统 DNS",if(hidden)"已隐藏" else raw.str("dns","未知"))
    net.datum("私人 DNS",if(hidden)"已隐藏" else raw.str("privateDns","不可见"))
    if (empty) return@with
    net.datum("解析器出口",address(raw.str("resolver"),report.dnsState))
    val matched=d.str("matches")
    if (matched.isNotBlank()) net.datum("直连参照重合",matched,gold)
    note("解析器出口由系统 DNS 查询 Akamai 取得，可能受到缓存和共享解析器影响。IPv6 可达或 DNS 重合都不能单独证明泄漏。")
    heading("线路质量")
    getChildAt(childCount-1).tag="quality"
    val quality=group(10)
    quality.line(report.performance.title,18,report.performance.tone.color(),true,8)
    quality.line(report.performance.explanation,14,ink,top=4)
    quality.note(report.performance.next)
    quality.datum(if(d.optBoolean("manual")) "响应中位数" else "单次响应",d.metric("latency"))
    quality.datum("响应波动",d.jitterLabel())
    val times=d.child("quality").optJSONArray("samples")
    if (times!=null && times.length()>0) quality.datum("HTTPS 采样",(0 until times.length()).joinToString(" / ") {
        val v=times.optLong(it,-1)
        if(v<0)"—" else "$v"
    }+" ms")
    quality.datum("丢包率",d.lossLabel())
    val icmp=d.child("icmp")
    if(icmp.has("sent")) quality.datum("Ping 回包","${icmp.optInt("received")} / ${icmp.optInt("sent")}")
    note("本地提示标准为出口查询耗时达到 1 秒提示偏慢，相邻响应平均波动达到 200 毫秒提示波动较大。两项都不影响 IP 信誉。")
    note(if(d.str("ipSource").contains("备用")) "使用备用出口查询，只测一次响应，无法计算波动。" else if(d.optBoolean("manual")) "波动取相邻有效 HTTPS 响应耗时差的平均值。丢包率来自 4 次独立 Ping，完全无回包可能是网络禁用了 ICMP。" else "自动监控只测一次 HTTPS 响应。手动检测可查看波动和 Ping 丢包率。")
    heading("平台连通性")
    getChildAt(childCount-1).tag="connection"
    val t=d.child("checks")
    if(t.length()==0) note("本次未检测公开网页。") else {
        note(report.siteSummary+"。"+report.siteNote+"。")
        val cards=group(10)
        sites.keys.forEachIndexed { i,name ->
            val report=t.child(name)
            val code=report.optInt("code")
            val ms=report.optLong("ms",-1)
            val row=cards.place(row().apply { pad(0,12) })
            row.fill(label(name,14,ink,true))
            val details=row.place(stack(),WRAP)
            details.line(report.str("state","未检测"),14,if(code in 200..299) teal else gold,true).gravity=Gravity.END
            val detail=listOfNotNull(code.takeIf { it>0 }?.let { "HTTP $it" },ms.takeIf { it>=0 }?.let { "$it ms" }).joinToString(" · ")
            if(detail.isNotEmpty()) details.line(detail,12,sub,top=3).gravity=Gravity.END
            if(i<sites.size-1) cards.separator()
        }
        note("只请求公开首页，不跟随跳转。403、重定向等结果描述本次网页请求，不能推断账号状态。")
    }
}
