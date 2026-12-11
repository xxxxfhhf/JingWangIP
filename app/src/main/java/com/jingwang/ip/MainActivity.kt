package com.jingwang.ip

import android.Manifest
import android.app.*
import android.content.*
import android.content.pm.PackageManager
import android.graphics.Color
import android.graphics.Typeface
import android.graphics.drawable.GradientDrawable
import android.os.*
import android.text.InputType
import android.view.View
import android.widget.*
import org.json.*
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale

class MainActivity : Activity() {
    private val prefs by lazy { getSharedPreferences("net",MODE_PRIVATE) }
    private lateinit var content: LinearLayout
    private lateinit var scan: Button
    private lateinit var monitor: Button
    private val green = Color.rgb(20,112,95)
    private val ink = Color.rgb(25,44,42)
    private val muted = Color.rgb(96,113,110)
    private val listener = SharedPreferences.OnSharedPreferenceChangeListener { _, key -> if (key in listOf("latest","busy","monitoring")) runOnUiThread { render() } }
    private fun dp(n:Int) = (n * resources.displayMetrics.density).toInt()
    private fun label(s:String, size:Int = 16, color:Int = ink, bold:Boolean = false) = TextView(this).apply { text=s; textSize=size.toFloat(); setTextColor(color); if(bold) setTypeface(null,Typeface.BOLD); setPadding(0,dp(5),0,dp(5)); setTextIsSelectable(true) }
    private fun bg(color:Int) = GradientDrawable().apply { setColor(color); cornerRadius=dp(18).toFloat() }
    private fun button(s:String, action:()->Unit) = Button(this).apply { text=s; isAllCaps=false; setOnClickListener { action() } }
    private fun block(title:String, lines:List<String>): LinearLayout = LinearLayout(this).apply { orientation=LinearLayout.VERTICAL; background=bg(Color.WHITE); setPadding(dp(18),dp(14),dp(18),dp(14)); layoutParams=LinearLayout.LayoutParams(-1,-2).apply { bottomMargin=dp(12) }; addView(label(title,18,green,true)); lines.forEach { addView(label(it)) } }
    override fun onCreate(state:Bundle?) {
        super.onCreate(state)
        window.statusBarColor=green; window.navigationBarColor=Color.WHITE
        val root=LinearLayout(this).apply { orientation=LinearLayout.VERTICAL; setBackgroundColor(Color.rgb(239,245,243)); setPadding(dp(16),dp(12),dp(16),0) }
        root.addView(label("净网 IP",28,green,true)); root.addView(label("VPN 网络诊断 · 0.1.0",13,muted))
        val actions=LinearLayout(this).apply { orientation=LinearLayout.HORIZONTAL }
        scan=button("深度检测") { consentThen("scan") }; monitor=button("开启监控") { if(prefs.getBoolean("monitoring",false)) stopService(Intent(this,MonitorService::class.java)) else consentThen("monitor") }
        actions.addView(scan,LinearLayout.LayoutParams(0,-2,1f)); actions.addView(monitor,LinearLayout.LayoutParams(0,-2,1f)); root.addView(actions)
        val nav=LinearLayout(this).apply { orientation=LinearLayout.HORIZONTAL }
        nav.addView(button("历史记录") { history() },LinearLayout.LayoutParams(0,-2,1f)); nav.addView(button("数据源设置") { settings() },LinearLayout.LayoutParams(0,-2,1f)); root.addView(nav)
        content=LinearLayout(this).apply { orientation=LinearLayout.VERTICAL; setPadding(0,dp(8),0,dp(16)) }
        root.addView(ScrollView(this).apply { addView(content) },LinearLayout.LayoutParams(-1,0,1f)); setContentView(root); render()
    }
    override fun onStart() { super.onStart(); prefs.registerOnSharedPreferenceChangeListener(listener); render() }
    override fun onStop() { prefs.unregisterOnSharedPreferenceChangeListener(listener); super.onStop() }
    private fun consentThen(action:String) {
        if(!prefs.getBoolean("consent",false)) {
            AlertDialog.Builder(this).setTitle("网络检测说明").setMessage("检测会向 ipify、ipapi.is 及所列网站发送 HTTPS 请求，服务方可看到应用出口 IP。配置 AbuseIPDB 密钥后也会查询该服务。不会读取账号、浏览记录或 VPN 配置。监控开启后每 5 分钟检测，并在网络变化时重新检测。历史记录仅存手机。")
                .setNegativeButton("取消",null).setPositiveButton("同意并检测") { _,_-> prefs.edit().putBoolean("consent",true).apply(); begin(action) }.show()
        } else begin(action)
    }
    private fun begin(action:String) {
        if(Build.VERSION.SDK_INT>=33 && checkSelfPermission(Manifest.permission.POST_NOTIFICATIONS)!=PackageManager.PERMISSION_GRANTED) requestPermissions(arrayOf(Manifest.permission.POST_NOTIFICATIONS),10)
        runCatching { startForegroundService(Intent(this,MonitorService::class.java).setAction(action)) }.onFailure { Toast.makeText(this,"无法启动服务，请检查系统设置",Toast.LENGTH_LONG).show() }
    }
    private fun obj(key:String, fallback:String="{}"):JSONObject = runCatching { JSONObject(prefs.getString(key,fallback).orEmpty()) }.getOrDefault(JSONObject())
    private fun yes(o:JSONObject,k:String):String = when(o.opt(k)) { true->"是"; false->"否"; else->"未知" }
    private fun timestamp(t:Long):String = if(t<=0) "尚未检测" else SimpleDateFormat("MM-dd HH:mm:ss",Locale.getDefault()).format(Date(t))
    private fun render() {
        val busy=prefs.getBoolean("busy",false); val monitoring=prefs.getBoolean("monitoring",false)
        scan.isEnabled=!busy; scan.text=if(busy) "检测中…" else "深度检测"; monitor.text=if(monitoring) "停止监控" else "开启监控"
        content.removeAllViews(); val d=obj("latest"); val p=d.optJSONObject("providers") ?: JSONObject(); val tests=d.optJSONObject("checks") ?: JSONObject()
        val score=if(d.optBoolean("stable") && !p.isNull("score")) p.optInt("score",-1).takeIf { it>=0 } else null
        content.addView(block("IP 信誉评分",listOf(score?.let { "$it / 100 · 本地估算" } ?: "— 数据不足或网络变化", "非 Claude 官方评分，不保证账号可用性", "检测时间：${timestamp(d.optLong("time"))} · ${if(monitoring) "监控运行中" else "监控未开启"}", "应用当前默认网络：${if(Probe.vpn(this)) "VPN" else "未识别为 VPN"}")))
        content.addView(block("出口与网络",listOf("IPv4：${d.optString("ipv4","未知")}","IPv6：${d.optString("ipv6","未知")}","归属地：${p.optString("country","未知")}","ASN：${p.optString("asn","未知")}","机构：${p.optString("org","未知")}","HTTPS 响应耗时：${d.optLong("latency",-1).takeIf { it>=0 }?.let { "$it ms" } ?: "未知"}","DNS 配置：${d.optString("dns","未知")}","IPv6 可达不等于泄漏；DNS 配置不等于实际解析出口。")))
        content.addView(block("IP 风险情报",listOf("机房：${yes(p,"is_datacenter")} · VPN：${yes(p,"is_vpn")}","代理：${yes(p,"is_proxy")} · Tor：${yes(p,"is_tor")}","近期滥用标记：${yes(p,"is_abuser")}","AbuseIPDB 风险：${if(p.isNull("abuse")) "未知" else p.optInt("abuse").toString()+" / 100"}","情报更新时间：${timestamp(p.optLong("checkedAt"))}","ipapi.is HTTP：${p.optInt("sourceA",-1)} · AbuseIPDB HTTP：${p.optInt("sourceB",-1)}","-1 未查询，0 请求失败。缺少密钥时风险字段可能不可用。")))
        val lines=listOf("Claude","ChatGPT","Gemini","GitHub","Google").map { name -> val t=tests.optJSONObject(name); val code=t?.optInt("code") ?: -1; val state=when(code){ -1->"未检测";0->"连接失败/超时";in 200..299->"HTTP 响应正常";in 300..399->"重定向，未跟随";in 400..499->"服务器响应，访问受限或请求不适用";else->"服务器异常" }; "$name：$state${if(code>0) " ($code · ${t?.optLong("ms")}ms)" else ""}" }
        content.addView(block("AI 平台连通性",lines+"只检测公开网页 HTTPS 响应，不登录、不验证账号。"))
        content.addView(label("分应用代理时，本 App 的出口可能不同于其他应用。后台监控受 Android 省电策略影响。",12,muted))
    }
    private fun settings() {
        val layout=LinearLayout(this).apply { orientation=LinearLayout.VERTICAL; setPadding(dp(20),dp(10),dp(20),0) }
        fun field(hint:String,k:String)=EditText(this).apply { this.hint=hint; inputType=InputType.TYPE_CLASS_TEXT or InputType.TYPE_TEXT_VARIATION_PASSWORD; setText(prefs.getString(k,"")); layout.addView(this) }
        layout.addView(label("可选 API 密钥仅保存在本应用私有存储（未加密），不会写入 Git。无密钥可测出口与连通性。",13,muted)); val a=field("ipapi.is API Key","ipapi"); val b=field("AbuseIPDB API Key","abuse")
        AlertDialog.Builder(this).setTitle("数据源设置").setView(layout).setNegativeButton("取消",null).setNeutralButton("撤销检测授权") { _,_-> stopService(Intent(this,MonitorService::class.java)); prefs.edit().putBoolean("consent",false).apply() }.setPositiveButton("保存") { _,_-> prefs.edit().putString("ipapi",a.text.toString().trim()).putString("abuse",b.text.toString().trim()).apply() }.show()
    }
    private fun history() {
        val h=runCatching { JSONArray(prefs.getString("history","[]").orEmpty()) }.getOrDefault(JSONArray())
        val items=(0 until h.length()).map { i-> val d=h.optJSONObject(i) ?: JSONObject(); "${timestamp(d.optLong("time"))}  ${d.optString("ip","未知").ifBlank { "未测得" }}  ${if(d.optBoolean("vpn")) "VPN" else "非 VPN/未知"}" }.toTypedArray()
        AlertDialog.Builder(this).setTitle("历史记录（最近 100 次）").setItems(if(items.isEmpty()) arrayOf("暂无记录") else items) { _,i-> if(i<h.length()) AlertDialog.Builder(this).setTitle("检测详情").setMessage(h.getJSONObject(i).toString(2)).setPositiveButton("关闭",null).show() }.setNegativeButton("关闭",null).setNeutralButton("清空") { _,_-> AlertDialog.Builder(this).setMessage("删除所有本地检测记录？").setNegativeButton("取消",null).setPositiveButton("删除") { _,_-> prefs.edit().remove("history").remove("latest").apply() }.show() }.show()
    }
}
