package com.jingwang.ip

import android.content.Intent
import android.graphics.Color
import android.provider.Settings
import android.text.InputType
import android.view.Gravity
import android.view.View
import android.widget.*
import com.google.android.material.dialog.MaterialAlertDialogBuilder
import com.google.android.material.materialswitch.MaterialSwitch
import com.google.android.material.textfield.TextInputEditText
import com.google.android.material.textfield.TextInputLayout
import org.json.JSONObject

internal fun MainActivity.saveDirect(d:JSONObject) {
    if (!d.valid() || d.flag("vpn")!=false) { toast("请选择有效的非 VPN 记录");return }
    MaterialAlertDialogBuilder(this).setTitle("确认这是直连网络？")
        .setMessage("手机未识别到 VPN，仍有可能配置了其他代理。确认后仅在本机保存这次的出口和 DNS，后续 VPN 检测会对比相同项目。")
        .setPositiveButton("保存参照") { _,_ ->
            val ref=JSONObject()
            for (key in listOf("ipv4","ipv6","ip","stable","vpn","resolver","time")) ref.put(key,d.opt(key))
            options.edit().putString("reference",ref.toString()).apply()
            toast("已保存直连参照")
            render()
        }.setNegativeButton("取消",null).show()
}

internal fun MainActivity.preferences(page:LinearLayout) = with(page) {
    fun LinearLayout.toggle(title:String,explanation:String,key:String) {
        val slot=place(row().apply { pad(0,12) })
        val copy=slot.fill(stack())
        copy.line(title,15,ink,true)
        copy.line(explanation,12,sub,top=4)
        val switch=MaterialSwitch(this@preferences).apply {
            isChecked=options.getBoolean(key,true)
            isClickable=false
            isFocusable=false
            importantForAccessibility=View.IMPORTANT_FOR_ACCESSIBILITY_NO
        }
        slot.place(switch,WRAP,left=12)
        slot.contentDescription=title+"，"+(if(switch.isChecked)"已开启" else "已关闭")
        slot.touch {
            whenFree {
                options.edit().putBoolean(key,!switch.isChecked).apply()
                render()
            }
        }
    }
    val monitor=group(2)
    val live=monitor.place(row().apply { pad(0,10) })
    live.fill(label("后台监控",17,ink,true))
    live.pill(if(Session.monitoring)"运行中" else "未开启",if(Session.monitoring)teal else sub,if(Session.monitoring)pale else rule)
    monitor.datum("检测间隔","每 ${options.interval} 分钟",teal) {
        whenFree {
            val times=listOf(5,15,30,60)
            MaterialAlertDialogBuilder(this@preferences).setTitle("检测间隔")
                .setSingleChoiceItems(times.map { "每 $it 分钟" }.toTypedArray(),times.indexOf(options.interval)) { dialog,i ->
                    options.edit().putInt("minutes",times[i]).apply()
                    dialog.dismiss()
                    render()
                }.show()
        }
    }
    monitor.separator()
    monitor.toggle("仅在 VPN 下监控","断开时暂停自动联网，手动检测可测直连。","vpnOnly")
    monitor.separator()
    monitor.datum("通知权限",if(canNotify())"允许" else "未开启",teal) {
        runCatching { startActivity(Intent(Settings.ACTION_APP_NOTIFICATION_SETTINGS).putExtra(Settings.EXTRA_APP_PACKAGE,packageName)) }
            .onFailure { toast("请在系统设置中打开通知") }
    }
    if(Session.monitoring) place(action("停止监控",R.drawable.ic_stop) { stop() },top=12)
    note("网络变化会触发复查。持续监控依赖前台服务，省电策略可能中断提醒。更改检测选项前请先停止监控。")
    heading("检测范围")
    val scope=group(10)
    scope.toggle("平台连通性","Claude、ChatGPT、Gemini、GitHub、Google 的公开首页。","sites")
    scope.separator()
    scope.toggle("DNS 出口采样","通过系统解析 whoami.akamai.net。","dnsProbe")
    scope.separator()
    scope.toggle("Ping 丢包检测","仅手动检测时向 1.1.1.1 发送 4 次 Ping。","ping")
    heading("直连参照")
    val direct=group(10)
    val ref=options.reference()
    if(ref==null) {
        direct.line("还没有直连参照",15,ink,true,9)
        direct.note("在你确认直连时手动检测，再到「诊断」保存结果。以后检测 VPN 时会对照 IPv4、IPv6 和 DNS。")
        direct.line("",4)
    } else {
        direct.datum("保存时间",stamp(ref.optLong("time")))
        direct.datum("直连出口",address(ref.str("ip")))
        direct.datum("解析器出口",address(ref.str("resolver")))
        direct.datum("移除参照","删除",red) {
            MaterialAlertDialogBuilder(this@preferences).setMessage("移除当前直连参照？").setNegativeButton("取消",null)
                .setPositiveButton("移除") { _,_-> options.edit().remove("reference").apply();render() }.show()
        }
    }
    heading("风险数据源")
    val apis=group(10)
    apis.datum("ProxyCheck","免密钥",teal)
    for ((name,key) in listOf("ipapi.is" to "ipapi","AbuseIPDB" to "abuse")) {
        apis.separator()
        apis.datum(name,if(options.contains("secret_$key"))"已配置" else "可选密钥",teal) { whenFree { keyDialog(name,key) } }
    }
    note("密钥由手机 Android Keystore 加密。ipapi.is 可补充滥用标记，AbuseIPDB 提供近 90 天的举报信息。")
    heading("本机数据与授权")
    val privacy=group(10)
    privacy.datum("检测范围","查看说明",teal) { showMessage("网络检测说明",consentInfo) }
    privacy.datum("检测记录","管理记录",teal) { navigate(2) }
    if(options.getBoolean("consent2",false)) privacy.datum("网络授权","撤销授权",red) {
        MaterialAlertDialogBuilder(this@preferences).setTitle("撤销联网检测授权？")
            .setMessage("将停止检测与后台监控，保留已有记录和密钥。再次检测前需要重新确认。")
            .setPositiveButton("撤销") { _,_->
                options.edit().putBoolean("consent2",false).apply()
                stop()
                Probe.clearCache()
                toast("已撤销授权")
                render()
            }.setNegativeButton("取消",null).show()
    } else privacy.datum("网络授权","未授权")
    line("净网 IP+   ·   0.2.0",12,sub,top=23).gravity=Gravity.CENTER
}

private fun MainActivity.keyDialog(name:String,key:String) {
    val exists=options.contains("secret_$key")
    val form=stack().apply { pad(22,8) }
    form.note(if(exists)"已加密保存。输入新密钥可替换原密钥。" else "密钥只发给 $name，使用 HTTPS 请求头传递。")
    val wrap=TextInputLayout(this).apply { hint="API Key" }
    val field=TextInputEditText(wrap.context).apply {
        inputType=InputType.TYPE_CLASS_TEXT or InputType.TYPE_TEXT_VARIATION_PASSWORD
        isSingleLine=true
        isSaveEnabled=false
        importantForAutofill=View.IMPORTANT_FOR_AUTOFILL_NO
    }
    wrap.addView(field)
    form.place(wrap,top=13)
    fun persist(value:String) {
        io.execute {
            val ok=runCatching { Secrets.save(options,mapOf(key to value));Probe.clearCache() }.isSuccess
            runOnUiThread {
                if(!isDestroyed) {
                    toast(if(ok) if(value.isEmpty())"已移除密钥" else "密钥已加密保存" else "保存失败，请检查密钥格式或手机密钥库")
                    render()
                }
            }
        }
    }
    val builder=MaterialAlertDialogBuilder(this).setTitle(name).setView(form)
        .setNegativeButton("取消",null).setPositiveButton("保存",null)
    if(exists) builder.setNeutralButton("移除密钥") { _,_ ->
        MaterialAlertDialogBuilder(this).setMessage("确认移除 $name 密钥？").setPositiveButton("移除") { _,_->persist("") }
            .setNegativeButton("取消",null).show()
    }
    val dialog=builder.show()
    dialog.getButton(android.content.DialogInterface.BUTTON_POSITIVE).setOnClickListener {
        val s=field.text?.toString()?.trim().orEmpty()
        if(s.isEmpty() || s.length>512 || s.any { it.code !in 33..126 }) wrap.error="请输入有效的 API 密钥"
        else { field.text?.clear(); dialog.dismiss();persist(s) }
    }
}

internal fun MainActivity.history(page:LinearLayout) = with(page) {
    if (reports.isEmpty()) {
        val intro=group(4)
        intro.place(symbol(R.drawable.ic_history).apply { pad(6) },h=60,top=20)
        intro.line("还没有检测记录",18,ink,true,10).gravity=Gravity.CENTER
        intro.line("每次检测会保留结果，最多 100 条。",13,sub,top=8).gravity=Gravity.CENTER
        intro.place(action("返回检测",R.drawable.ic_scan) { navigate(0) },top=22)
        intro.line("",5)
        return@with
    }
    val stats=group(4)
    val values=reports.take(20).asReversed().map(Review::risk)
    stats.line("最近 ${values.size} 次 IP 风险",17,ink,true,11)
    if(values.any { it!=null }) {
        stats.place(RiskChart(this@history,values),h=75,top=10)
        stats.note("从早到晚 · 分数越低越好 · 灰点表示无数据")
    } else stats.note("还没有可用的风险值，暂无趋势。")
    val changes=reports.count { it.optBoolean("changed") }
    val risk=reports.count { Review.abuse(it) || (Review.risk(it) ?: -1)>=76 }
    stats.datum("全部记录","${reports.size} 次   ·   出口变化 $changes 次")
    val filters=listOf("全部记录","出口变化","高风险或异常活动","检测未完成")
    heading(filters[historyMode],"筛选") {
        MaterialAlertDialogBuilder(this@history).setTitle("筛选记录").setSingleChoiceItems(filters.toTypedArray(),historyMode) { dialog,i ->
            historyMode=i
            historyLimit=15
            dialog.dismiss()
            render(true)
        }.show()
    }
    val list=reports.filter { when(historyMode) {
        1 -> it.optBoolean("changed")
        2 -> Review.abuse(it) || (Review.risk(it) ?: -1)>=76
        3 -> !it.valid()
        else -> true
    } }
    if(list.isEmpty()) note("没有符合条件的记录。")
    else {
        val items=group(10)
        list.take(historyLimit).forEachIndexed { i,d ->
            val item=items.place(row().apply { pad(0,14) })
            val left=item.fill(stack())
            left.line(address(d.str("ip")),15,ink,true)
            left.line(stamp(d.optLong("time"))+" · "+d.str("kind","未知"),12,sub,top=5)
            val right=item.place(stack(),WRAP,left=6)
            right.line(Review.title(d),13,d.level(),true).gravity=Gravity.END
            right.line(Review.risk(d)?.let { "风险 $it" } ?: "风险未知",12,sub,top=5).gravity=Gravity.END
            item.place(symbol(R.drawable.ic_next,quiet),15,15,left=5)
            item.touch { openReport(d) }
            if(i<minOf(historyLimit,list.size)-1) items.separator()
        }
    }
    if(list.size>historyLimit) place(action("再显示 ${minOf(list.size-historyLimit,15)} 条") {
        historyLimit+=15
        render()
    },top=12)
    note("全部记录中有 $risk 次高风险或异常活动。点开单条可查看当时的各项检测依据。")
    place(action("清空所有记录") {
        whenFree {
            MaterialAlertDialogBuilder(this@history).setTitle("清空全部检测记录？")
                .setMessage("包括筛选外的记录和最近结果，清空后无法恢复。单独保存的直连参照与密钥会保留。")
                .setNegativeButton("取消",null).setPositiveButton("清空") { _,_->
                    io.execute {
                        val ok=runCatching { Ledger.get(applicationContext).clear(); Probe.clearCache() }.isSuccess
                        runOnUiThread {
                            if(ok) {
                                historyMode=0
                                Session.summary=""
                                Session.revision++
                                Session.update()
                            } else if(!isDestroyed) toast("清空失败，请重试")
                        }
                    }
                }.show()
        }
    }.apply { setTextColor(red); backgroundTintList=android.content.res.ColorStateList.valueOf(Color.WHITE) },top=16)
}
