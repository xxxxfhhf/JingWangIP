package com.jingwang.ip

import android.graphics.Color
import android.graphics.drawable.GradientDrawable
import android.view.Gravity
import android.view.View
import android.widget.*
import org.json.JSONObject

internal fun JSONObject.networkValue(key:String) = child("proxy").str(key,child("ipapi").str(key))
internal fun JSONObject.location() = listOf(networkValue("country"),networkValue("city")).filter { it.isNotBlank() }.distinct().joinToString(" · ")
internal fun JSONObject.organization() = listOf(networkValue("asn"),networkValue("org")).filter { it.isNotBlank() }.joinToString("  ")
internal fun JSONObject.loss() = child("icmp").let {
    when {
        !it.isNull("loss") -> "${it.optInt("loss")}%"
        it.optInt("sent")>0 -> "无回包"
        else -> "—"
    }
}
internal fun JSONObject.metric(key:String) = child("quality").number(key)?.let { "$it ms" } ?: "—"
internal fun JSONObject.level() = when {
    !valid() -> sub
    Review.abuse(this) || (Review.risk(this) ?: -1)>=76 -> red
    (Review.risk(this) ?: -1)>=26 || str("matches").contains("IP") -> gold
    Review.risk(this)!=null -> teal
    else -> sub
}
private fun JSONObject.reason():String {
    val proxy=child("proxy")
    val abuse=child("abuse")
    return when {
        length()==0 -> "查看出口 IP、风险和连接质量"
        str("error")=="出口不稳定" -> "同次检测返回多个 IP，建议复测"
        !valid() -> "检查网络连接后重新检测"
        child("ipapi").flag("abuser")==true -> "ipapi.is 发现近期滥用标记"
        proxy.flag("compromised")==true -> "来源标记此 IP 可能已被入侵"
        proxy.optLong("attacks")>0 -> "来源记录了 ${proxy.optLong("attacks")} 次异常活动"
        abuse.optInt("abuse")>=50 -> "滥用置信度 ${abuse.optInt("abuse")} / 100"
        str("matches").contains("IP") -> "${str("matches")} 与直连参照相同"
        Review.risk(this)!=null -> "ProxyCheck 风险 ${Review.risk(this)} / 100"
        reputationLine()!=null -> "本地信誉 ${reputationLine()}，见诊断"
        else -> "风险来源${proxy.str("state","数据缺失")}，点诊断查看"
    }
}
internal fun JSONObject.reputationLine() = Review.reputation(this)?.let { "$it / 100" }

internal fun MainActivity.dashboard(page:LinearLayout,link:Link) = with(page) {
    val d = newest
    val has=d.length()>0
    val stale=has && (link.network==null || d.flag("vpn")!=link.vpn || d.str("kind")!=link.kind)
    val busy=Session.running
    val on=Session.monitoring
    val waiting=on && options.getBoolean("vpnOnly",true) && link.vpn!=true
    val banner=place(stack().apply {
        background=GradientDrawable(GradientDrawable.Orientation.TL_BR,intArrayOf(0xff10333e.toInt(),0xff07574f.toInt())).apply {
            cornerRadius=dp(23).toFloat()
        }
        pad(17,17)
    })
    val top=banner.place(row())
    val text=top.fill(stack())
    val overline=when {
        busy -> "正在检测"
        waiting -> "监控已开启"
        stale -> "上次结果  ·  网络已变化"
        has -> if(on) "最近检测  ·  监控中" else "最近检测"
        else -> "VPN 纯净度检测"
    }
    text.line(overline,13,light,true)
    val headline=when {
        busy -> Session.status
        waiting -> "等待 VPN"
        !has && link.network==null -> "网络未连接"
        else -> Review.title(d)
    }
    text.line(headline,if(headline.length>6) 22 else 26,Color.WHITE,true,8)
    val reason=when {
        busy -> "正在核对本应用的网络数据"
        waiting -> "已暂停联网，连接后自动恢复"
        !has && link.network==null -> "连接网络后即可开始检测"
        else -> d.reason()
    }
    text.line(reason,12,light,top=7)
    top.place(Radar(this@dashboard),83,90,left=3)
    if(busy) banner.place(ProgressBar(this@dashboard,null,android.R.attr.progressBarStyleHorizontal).apply {
        isIndeterminate=true
        indeterminateTintList=android.content.res.ColorStateList.valueOf(mint)
    },h=5,top=8)
    val buttons=banner.place(row(),top=18)
    val scanText=when { busy && on -> "检测中"; busy -> "取消检测"; has -> "重新检测"; else -> "开始检测" }
    val scan=buttons.fill(action(scanText,if (busy) R.drawable.ic_stop else R.drawable.ic_scan,primary=true) { runTest(false) })
    val monitor=buttons.fill(action(if(on)"停止监控" else "开启监控",if(on) R.drawable.ic_stop else R.drawable.ic_pulse,dim=true) { runTest(true) },10)
    if(busy) {
        if(on) { scan.isEnabled=false; scan.alpha=0.65f }
        else { monitor.isEnabled=false; monitor.alpha=0.6f }
    }
    if (Session.summary.isNotBlank()) line(Session.summary,13,gold,true,10)
    if (on && !canNotify()) line("系统通知已关闭，后台提醒无法显示",13,gold,true,10)
    if (on && Session.status.isNotBlank() && !busy && !waiting) note(Session.status)
    heading("网络概览",if(has) stamp(d.optLong("time")) else "本应用默认网络")
    val net=group(10)
    val entry=net.place(row().apply { pad(0,10) })
    entry.place(symbol(R.drawable.ic_globe).apply { pad(8); background=box(pale,14) },40,40)
    val info=entry.fill(stack(),11)
    info.line(if(d.str("ip").isNotEmpty()) address(d.str("ip")) else "公网出口 IP",17,ink,true)
    info.line(when {
        !has -> "检测后显示归属地与运营商"
        !d.valid() && d.str("v4state").isNotEmpty() -> "IPv4 ${d.str("v4state")} · IPv6 ${d.str("v6state")}"
        !d.valid() -> "网络恢复后请重试"
        else -> listOf(d.location(),d.networkValue("asn")).filter { it.isNotBlank() }.joinToString("  ").ifBlank { "归属信息暂缺" }
    },12,sub,top=4)
    if(d.str("ip").isNotBlank()) {
        entry.place(symbol(R.drawable.ic_copy,sub).apply { pad(10) },42,42)
        entry.touch { copyIp(d.str("ip")) }
        entry.contentDescription="${address(d.str("ip"))}，点击复制"
    } else {
        entry.place(symbol(R.drawable.ic_next,quiet),17,17)
        entry.touch { navigate(1) }
    }
    net.separator()
    val metrics=net.place(row().apply { pad(0,11) })
    listOf("响应中位数" to d.metric("latency"),"响应波动" to d.metric("jitter"),"丢包率" to d.loss()).forEachIndexed { i,(title,value) ->
        if (i>0) metrics.place(View(this@dashboard).apply { setBackgroundColor(rule) },1,26)
        val col=metrics.fill(stack())
        col.line(value,16,if(has)ink else quiet,true).gravity=Gravity.CENTER
        col.line(title,12,sub,top=5).gravity=Gravity.CENTER
    }
    metrics.touch { detailAt("quality") }
    heading("检测项目","查看诊断") { navigate(1) }
    val results=group(9)
    val tests=d.child("checks")
    val http=sites.keys.count { tests.child(it).optInt("code") in 200..299 }
    val proxyRisk=Review.risk(d)
    fun item(icon:Int,title:String,summary:String,color:Int=if(has) ink else sub) {
        val r=results.place(row().apply { minimumHeight=dp(53); pad(0,8) })
        r.place(symbol(icon),21,21)
        r.place(label(title,14,ink,true),WRAP,left=10)
        r.fill(label(summary,13,color),8).gravity=Gravity.END
        r.place(symbol(R.drawable.ic_next,quiet),15,15,left=6)
        r.touch {
            detailAt(when(icon) {
                R.drawable.ic_route -> "dns"
                R.drawable.ic_cloud -> "connection"
                else -> "risks"
            })
        }
    }
    item(R.drawable.ic_status,"IP 风险",when {
        !has -> "免密钥可测"
        proxyRisk!=null -> "$proxyRisk / 100"
        else -> "数据不足"
    },d.level())
    results.separator()
    item(R.drawable.ic_route,"DNS 与 IPv6",when {
        !has -> if (options.reference()!=null) "已设参照" else "待检测"
        !d.valid() -> "待复测"
        d.str("matches").isNotBlank() -> "参照重合"
        d.str("resolver").isBlank() -> "DNS 未测得"
        d.str("ipv6").isBlank() -> "IPv6 未测得"
        else -> "已采样"
    },if(d.str("matches").isNotEmpty()) gold else sub)
    results.separator()
    item(R.drawable.ic_cloud,"平台连通性",when {
        !has -> if(options.getBoolean("sites",true))"5 个站点" else "已关闭"
        tests.length()==0 -> "未检测"
        else -> "$http / ${tests.length()} 正常响应"
    },if(http==5)teal else sub)
    note(if(has) "IP 风险分越低越好。仅反映公开数据，不能判断账号可用性。" else "仅检测净网 IP+ 的网络出口。分应用代理可能让其他应用走不同线路。",14)
}
