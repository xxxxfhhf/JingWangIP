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
internal fun Tone.color() = when(this) {
    Tone.CLEAR -> teal
    Tone.NOTICE -> gold
    Tone.ALERT -> red
    Tone.UNKNOWN -> sub
}
internal fun Tone.backgroundTint() = when(this) {
    Tone.CLEAR -> pale
    Tone.NOTICE -> Color.rgb(255,242,217)
    Tone.ALERT -> Color.rgb(255,232,229)
    Tone.UNKNOWN -> Color.rgb(237,242,245)
}
internal fun JSONObject.level() = Assessment(this).let {
    if (it.protection.tone==Tone.ALERT) red else it.integrity.tone.color()
}
internal fun JSONObject.jitterLabel() = if (child("quality").isNull("jitter")) {
    if(!optBoolean("manual") && valid()) "需手动测" else "未测得"
} else metric("jitter")
internal fun JSONObject.lossLabel() = when {
    loss()!="—" -> loss()
    flag("pingEnabled")==false -> "已关闭"
    !optBoolean("manual") && valid() -> "需手动测"
    else -> "未测得"
}
internal fun JSONObject.reputationLine() = Review.reputation(this)?.let { "$it / 100" }

internal fun MainActivity.dashboard(page:LinearLayout,link:Link) = with(page) {
    val d = newest
    val has=d.length()>0
    val report=Assessment(d)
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
        stale -> "网络已变化"
        else -> report.headline
    }
    text.line(headline,if(headline.length>6) 22 else 26,Color.WHITE,true,8)
    val reason=when {
        busy -> "正在核对本应用的网络数据"
        waiting -> "已暂停联网，连接后自动恢复"
        !has && link.network==null -> "连接网络后即可开始检测"
        stale -> "下方为上次结果，请重新检测"
        !has -> "检查出口信誉、连接与响应速度"
        else -> report.summary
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
    heading(if(stale || busy || waiting) "上次检测" else "检测解读",if(has) stamp(d.optLong("time")) else "仅限本应用")
    val results=group(9,14)
    fun item(icon:Int,title:String,tag:String,display:Finding,hint:String,caption:String=display.explanation) {
        val entry=results.place(row().apply { pad(0,12); minimumHeight=dp(55) })
        val body=entry.fill(stack())
        val header=body.place(row())
        header.place(symbol(icon),19,19)
        header.fill(label(title,14,ink,true),8)
        val tone=if(has)display.tone else Tone.UNKNOWN
        header.pill(if(has)display.title else "待检测",tone.color(),tone.backgroundTint())
        body.line(if(has)caption else hint,13,sub,top=5)
        entry.place(symbol(R.drawable.ic_next,quiet),15,15,left=5)
        entry.touch { detailAt(tag) }
    }
    val reputation=if (report.score!=null && report.integrity.tone!=Tone.ALERT)
        "风险 ${report.score}/100，越低越好。"+report.abuseNote
    else report.integrity.explanation
    item(R.drawable.ic_status,"IP 纯净度","integrity",report.integrity,"查看机房标记、异常活动和举报",reputation)
    results.separator()
    item(R.drawable.ic_route,"连接安全","safety",report.protection,"对照直连时的公网出口和 DNS")
    results.separator()
    item(R.drawable.ic_pulse,"线路质量","quality",report.performance,"查看响应速度、波动和丢包")
    results.separator()
    val status=Finding(report.siteSummary,report.siteNote,"",when {
        report.checkedSites.isEmpty() -> Tone.UNKNOWN
        report.okCount==report.checkedSites.size -> Tone.CLEAR
        else -> Tone.NOTICE
    })
    item(R.drawable.ic_cloud,"平台连通性","connection",status,"仅检查公开网页，不登录账号")
    heading("网络概览","查看诊断") { navigate(1) }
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
    listOf("响应耗时" to d.metric("latency"),"响应波动" to if(has) d.jitterLabel() else "—","丢包率" to if(has) d.lossLabel() else "—").forEachIndexed { i,(title,value) ->
        if (i>0) metrics.place(View(this@dashboard).apply { setBackgroundColor(rule) },1,26)
        val col=metrics.fill(stack())
        col.line(value,16,if(has)ink else quiet,true).gravity=Gravity.CENTER
        col.line(title,12,sub,top=5).gravity=Gravity.CENTER
    }
    metrics.touch { detailAt("quality") }
    note("只检查本应用的出口，分应用代理可能使用不同线路。IP 风险分越低越好，无法换算为安全概率。",14)
}
