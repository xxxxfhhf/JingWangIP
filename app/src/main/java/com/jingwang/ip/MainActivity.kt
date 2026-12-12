package com.jingwang.ip

import android.Manifest
import android.app.NotificationManager
import android.content.*
import android.content.pm.PackageManager
import android.graphics.*
import android.net.*
import android.os.*
import android.view.*
import android.widget.*
import androidx.activity.OnBackPressedCallback
import androidx.appcompat.app.AppCompatActivity
import com.google.android.material.bottomnavigation.BottomNavigationView
import com.google.android.material.dialog.MaterialAlertDialogBuilder
import com.google.android.material.navigation.NavigationBarView
import org.json.JSONObject
import java.text.SimpleDateFormat
import java.util.*
import java.util.concurrent.Executors

class MainActivity : AppCompatActivity() {
    internal val io = Executors.newSingleThreadExecutor()
    internal var reports = emptyList<JSONObject>()
    internal var selected: JSONObject? = null
    internal var historyMode = 0
    internal var historyLimit = 15
    private var targetSection: String? = null
    private var historyOffset = 0
    internal fun openReport(record: JSONObject) {
        historyOffset = scroll.scrollY
        selected = record
        render(true)
    }
    internal fun detailAt(section: String) {
        targetSection=section
        navigate(1)
    }
    private fun backToHistory() {
        selected=null
        render(true)
        scroll.post { scroll.scrollTo(0,historyOffset) }
    }
    internal var hidden: Boolean
        get() = options.getBoolean("private",false)
        set(value) { options.edit().putBoolean("private",value).apply() }
    internal val newest get() = reports.firstOrNull() ?: JSONObject()
    private var rev = -1L
    private var reading = false
    private var tab = 0
    private lateinit var screen: LinearLayout
    private lateinit var toolbar: LinearLayout
    private lateinit var nav: BottomNavigationView
    private lateinit var scroll: ScrollView
    private val callback = object: ConnectivityManager.NetworkCallback() {
        override fun onAvailable(network:Network) = networkUpdate()
        override fun onLost(network:Network) = networkUpdate()
        override fun onCapabilitiesChanged(network: Network,caps:NetworkCapabilities) = networkUpdate()
    }
    private var liveSignature = ""
    private fun networkUpdate() = runOnUiThread {
        if (!isFinishing && !isDestroyed && liveSignature != Link.read(this).signature) render()
    }
    private val labels = listOf("检测","诊断","记录","设置")
    private val icons = listOf(R.drawable.ic_scan,R.drawable.ic_details,R.drawable.ic_history,R.drawable.ic_settings)
    override fun onCreate(state:Bundle?) {
        super.onCreate(state)
        tab=state?.getInt("tab") ?: 0
        selected=state?.getString("item")?.let { runCatching { JSONObject(it) }.getOrNull() }
        val root=stack()
        toolbar=root.place(row().apply { pad(18,8); minimumHeight=dp(62) })
        screen=stack().apply { setPadding(dp(16),dp(4),dp(16),dp(26)) }
        scroll=ScrollView(this).apply {
            isVerticalScrollBarEnabled=false
            addView(screen,FrameLayout.LayoutParams(MATCH,WRAP))
        }
        root.place(scroll,h=0,weight=1f)
        root.separator()
        nav=BottomNavigationView(this).apply {
            setBackgroundColor(Color.WHITE)
            elevation=0f
            labelVisibilityMode=NavigationBarView.LABEL_VISIBILITY_LABELED
            labels.forEachIndexed { i,s -> menu.add(0,i+1,i,s).setIcon(icons[i]) }
            selectedItemId=tab+1
            setOnItemSelectedListener { item ->
                tab=item.itemId-1
                selected=null
                render(reset=true)
                true
            }
        }
        root.place(nav)
        setContentView(root)
        onBackPressedDispatcher.addCallback(this,object: OnBackPressedCallback(true) {
            override fun handleOnBackPressed() {
                when {
                    selected!=null -> backToHistory()
                    tab!=0 -> navigate(0)
                    else -> finish()
                }
            }
        })
        render()
    }
    override fun onSaveInstanceState(out: Bundle) {
        out.putInt("tab",tab)
        out.putString("item",selected?.toString())
        super.onSaveInstanceState(out)
    }
    override fun onStart() {
        super.onStart()
        Session.listener = ::update
        runCatching { getSystemService(ConnectivityManager::class.java).registerDefaultNetworkCallback(callback) }
        update()
    }
    override fun onStop() {
        Session.listener = null
        runCatching { getSystemService(ConnectivityManager::class.java).unregisterNetworkCallback(callback) }
        super.onStop()
    }
    override fun onDestroy() { io.shutdown(); super.onDestroy() }
    private fun update() {
        if (rev!=Session.revision && !reading) {
            reading=true
            val expected = Session.revision
            io.execute {
                val data=runCatching { Ledger.get(applicationContext).recent() }
                runOnUiThread {
                    if (isDestroyed || isFinishing) return@runOnUiThread
                    reading=false
                    rev=expected
                    reports=data.getOrElse { toast("无法读取历史记录");emptyList() }
                    if (rev!=Session.revision) update() else render()
                }
            }
        } else if (tab!=2 && selected==null) render()
    }
    internal fun navigate(index:Int) { nav.selectedItemId=index+1 }
    internal fun render(reset:Boolean=false) {
        val offset=if(reset) 0 else scroll.scrollY
        toolbar.removeAllViews()
        screen.removeAllViews()
        val link = Link.read(this)
        liveSignature=link.signature
        val detail=selected
        if (detail!=null) {
            val back=symbol(R.drawable.ic_next,ink).apply { rotation=180f; pad(10); contentDescription="返回记录" }
            toolbar.place(back,44,44).touch { backToHistory() }
            toolbar.fill(label("检测详情",21,ink,true))
        } else {
            if (tab==0) {
                toolbar.place(ImageView(this).apply { setImageResource(R.drawable.ic_launcher) },32,32)
                toolbar.fill(label("净网 IP+",22,ink,true),10)
                toolbar.pill(link.kind,if(link.vpn==true)teal else sub,if(link.vpn==true)pale else rule)
            } else toolbar.fill(label(listOf("","网络诊断","检测记录","设置")[tab],23,ink,true))
        }
        val eye=symbol(if(hidden) R.drawable.ic_secret else R.drawable.ic_eye,sub).apply {
            pad(12)
            importantForAccessibility=View.IMPORTANT_FOR_ACCESSIBILITY_YES
            contentDescription=if(hidden) "显示 IP 地址" else "隐藏 IP 地址"
        }
        toolbar.place(eye,48,48).touch { hidden=!hidden; render() }
        if(detail!=null) diagnostics(screen,detail,true) else when(tab) {
            0 -> dashboard(screen,link)
            1 -> diagnostics(screen,newest,false)
            2 -> history(screen)
            3 -> preferences(screen)
        }
        val anchor = targetSection?.let { screen.findViewWithTag<View>(it) }
        targetSection = null
        scroll.post { scroll.scrollTo(0,anchor?.let { it.top - dp(10) } ?: offset) }
    }
    internal fun toast(text:String) = Toast.makeText(this,text,Toast.LENGTH_SHORT).show()
    internal fun whenFree(block:()->Unit) {
        if (Session.running || Session.monitoring) toast("请先停止监控或等待本次检测结束") else block()
    }
    internal fun showMessage(title:String,message:String) {
        MaterialAlertDialogBuilder(this).setTitle(title).setMessage(message).setPositiveButton("知道了",null).show()
    }
    internal fun stamp(t:Long,full:Boolean=false) = if(t<=0) "尚未检测" else
        SimpleDateFormat(if(full) "yyyy-MM-dd HH:mm:ss" else "MM-dd HH:mm",Locale.CHINA).format(Date(t))
    internal fun address(ip:String,missing:String="未测得") = when {
        ip.isBlank() -> missing
        hidden -> Address.hide(ip)
        else -> ip
    }
    internal fun copyIp(ip:String) {
        if (hidden || ip.isEmpty()) { toast(if(hidden)"请先点右上角显示地址" else "暂无地址"); return }
        val clip=ClipData.newPlainText("净网 IP+",ip)
        if(Build.VERSION.SDK_INT>=33) clip.description.extras=PersistableBundle().apply { putBoolean(ClipDescription.EXTRA_IS_SENSITIVE,true) }
        getSystemService(ClipboardManager::class.java).setPrimaryClip(clip)
        if(Build.VERSION.SDK_INT<33) toast("地址已复制")
    }
    internal fun stop() {
        stopService(Intent(this,MonitorService::class.java))
        Session.summary=""
        Session.update()
    }
    internal fun runTest(monitor:Boolean) {
        if (monitor && Session.monitoring || !monitor && Session.running) { stop();return }
        if (!monitor && Session.monitoring && options.getBoolean("vpnOnly",true) && Link.read(this).vpn!=true) {
            toast("仅 VPN 监控已开启，请先停止监控再测直连")
            return
        }
        if (!options.getBoolean("consent2",false)) {
            MaterialAlertDialogBuilder(this).setTitle("开始前，请确认检测范围")
                .setMessage(consentInfo).setNegativeButton("取消",null)
                .setPositiveButton(if(monitor)"同意并开启" else "同意并检测") { _,_ ->
                    options.edit().putBoolean("consent2",true).apply()
                    startCheck(monitor)
                }.show()
        } else startCheck(monitor)
    }
    private fun startCheck(monitor:Boolean) {
        if (monitor && Build.VERSION.SDK_INT>=33 && checkSelfPermission(Manifest.permission.POST_NOTIFICATIONS)!=PackageManager.PERMISSION_GRANTED) {
            requestPermissions(arrayOf(Manifest.permission.POST_NOTIFICATIONS),81)
        } else begin(monitor)
    }
    override fun onRequestPermissionsResult(requestCode:Int,permissions:Array<out String>,grantResults:IntArray) {
        super.onRequestPermissionsResult(requestCode,permissions,grantResults)
        if (requestCode==81 && grantResults.isNotEmpty()) {
            if(grantResults[0] != PackageManager.PERMISSION_GRANTED) toast("未授权通知，无法在后台提醒你")
            if(options.getBoolean("consent2",false)) begin(true)
        }
    }
    private fun begin(monitor:Boolean) {
        runCatching { startForegroundService(Intent(this,MonitorService::class.java).setAction(if(monitor)"monitor" else "scan")) }
            .onFailure { toast("无法启动检测，请检查后台运行权限") }
    }
    internal fun canNotify() = getSystemService(NotificationManager::class.java).areNotificationsEnabled()
    internal val consentInfo get() = "净网 IP+ 只检测本应用的网络，不接管 VPN，不读取账号或浏览记录。\n\nipify 用于确认出口。ProxyCheck、ipapi.is 和已配置的 AbuseIPDB 会收到出口 IP。可选检测会访问 5 个公开网页，通过系统 DNS 查询 Akamai，手动检测可向 1.1.1.1 发送 4 次 Ping。\n\n监控按设置的间隔及网络变化触发，默认断开 VPN 后暂停。最近 100 条记录只保存在本机。可在设置中关闭单项检测、清空记录或撤销授权。"
}
