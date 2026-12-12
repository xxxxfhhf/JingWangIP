package com.jingwang.ip

import android.app.*
import android.content.*
import android.net.*
import android.os.*
import org.json.JSONObject
import java.util.concurrent.Executors

// Runtime flags belong to this process. A killed service must never leave a permanent "busy" flag.
internal object Session {
    var running = false
    var monitoring = false
    var status = ""
    var summary = ""
    var revision = 0L
    var listener: (() -> Unit)? = null
    fun update(text: String = "") {
        status = text
        listener?.invoke()
    }
}

class MonitorService : Service() {
    private val main = Handler(Looper.getMainLooper())
    private val worker = Executors.newSingleThreadExecutor()
    private val cm by lazy { getSystemService(ConnectivityManager::class.java) }
    private val notifications by lazy { getSystemService(NotificationManager::class.java) }
    @Volatile private var active = true
    @Volatile private var epoch = 0
    private var activeProbe: Probe? = null
    private var stamp = ""
    private var networkReady = false
    private var vpnBefore = false
    private var lastAlert = ""

    private val periodic = Runnable { request(false) }
    private val settle = Runnable { request(false) }
    private val callback = object : ConnectivityManager.NetworkCallback() {
        override fun onAvailable(network: Network) = refresh()
        override fun onLost(network: Network) = refresh()
        override fun onCapabilitiesChanged(network: Network, caps: NetworkCapabilities) = refresh()
        override fun onLinkPropertiesChanged(network: Network, properties: LinkProperties) = refresh()
        private fun refresh() { main.post { networkChanged() } }
    }

    override fun onCreate() {
        super.onCreate()
        notifications.createNotificationChannel(NotificationChannel("monitor","监控状态",NotificationManager.IMPORTANCE_LOW))
        notifications.createNotificationChannel(NotificationChannel("alert","网络变化",NotificationManager.IMPORTANCE_DEFAULT))
    }
    private fun note(message: String, alert: Boolean = false): Notification {
        val open = PendingIntent.getActivity(this,0,Intent(this,MainActivity::class.java)
            .addFlags(Intent.FLAG_ACTIVITY_SINGLE_TOP or Intent.FLAG_ACTIVITY_CLEAR_TOP),PendingIntent.FLAG_IMMUTABLE)
        val stop = PendingIntent.getService(this,1,Intent(this,MonitorService::class.java).setAction("stop"),PendingIntent.FLAG_IMMUTABLE)
        val builder = Notification.Builder(this,if (alert) "alert" else "monitor")
            .setSmallIcon(R.drawable.ic_status).setContentTitle("净网 IP+").setContentText(message)
            .setVisibility(Notification.VISIBILITY_PRIVATE).setContentIntent(open)
            .setOnlyAlertOnce(!alert).setOngoing(!alert).setAutoCancel(alert)
        if (!alert) builder.addAction(Notification.Action.Builder(null as android.graphics.drawable.Icon?,
            if (Session.monitoring) "停止监控" else "取消检测",stop).build())
        return builder.build()
    }
    private fun notifyUser(message: String, alert: Boolean = false) {
        if (alert && lastAlert == message) return
        if (alert) lastAlert = message
        runCatching { notifications.notify(if (alert) 2 else 1,note(message,alert)) }
    }
    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        if (intent?.action == "stop" || !options.getBoolean("consent2",false)) {
            shutdown()
            return START_NOT_STICKY
        }
        val monitor = intent?.action == "monitor"
        Session.monitoring = Session.monitoring || monitor
        try {
            startForeground(1,note("正在检查网络"))
            if (!networkReady) {
                val link = Link.read(this)
                stamp = link.signature
                vpnBefore = link.vpn == true
                cm.registerDefaultNetworkCallback(callback)
                networkReady = true
            }
            request(!monitor)
        } catch (_: Exception) {
            Session.summary = "启动失败，请检查系统通知与后台权限"
            shutdown()
        }
        return START_NOT_STICKY
    }
    private fun networkChanged() {
        if (!active || !networkReady) return
        val link = Link.read(this)
        if (stamp == link.signature) return
        stamp = link.signature
        if (Session.monitoring && vpnBefore && link.vpn != true) notifyUser("VPN 已断开或不再是本应用默认网络",true)
        if (link.vpn == true && !vpnBefore) lastAlert = ""
        vpnBefore = link.vpn == true
        epoch++
        activeProbe?.cancel()
        activeProbe = null
        main.removeCallbacks(periodic)
        main.removeCallbacks(settle)
        if (!Session.monitoring) {
            Session.summary = "检测中网络已切换，请重新检测"
            shutdown()
            return
        }
        // An automatic rescan must respect the user's VPN-only preference.

        Session.running = false
        Session.update("等待网络稳定")
        main.postDelayed(settle,2000L)
    }
    private fun request(deep: Boolean) {
        if (!active || !options.getBoolean("consent2",false)) { shutdown(); return }
        if (Session.running) return
        main.removeCallbacks(periodic)
        main.removeCallbacks(settle)
        val link = Link.read(this)
        if (Session.monitoring && !deep && options.getBoolean("vpnOnly",true) && link.vpn != true) {
            val message = "等待 VPN 连接，已暂停联网"
            notifyUser(message)
            Session.update(message)
            main.postDelayed(periodic,options.interval*60000L)
            return
        }
        val token = ++epoch
        val probe = Probe(this,link,deep)
        activeProbe = probe
        Session.running = true
        Session.summary = ""
        Session.update("检测出口与连接")
        notifyUser("正在检测出口和网络状态")
        worker.execute {
            val output = try {
                probe.run { message -> main.post { if (token == epoch && active) Session.update(message) } }
            } catch (_: Exception) {
                link.record().put("error","检测中断")
            } finally { probe.cancel() }
            if (Thread.currentThread().isInterrupted || token != epoch || !active) return@execute
            val saved = runCatching {
                val db = Ledger.get(this)
                val previous = db.recent(1,validOnly=true).firstOrNull()
                output.put("changed",Review.changed(previous,output))
                output.put("matches",Review.matches(output,options.reference()).joinToString("、"))
                if (token == epoch && active && options.getBoolean("consent2",false) && link.signature == Link.read(this).signature) {
                    db.add(output)
                    true
                } else false
            }.getOrDefault(false)
            main.post {
                if (!active || token != epoch) return@post
                activeProbe = null
                Session.running = false
                if (saved) Session.revision++ else Session.summary = "网络变化或记录写入失败，请重试"
                if (!Session.monitoring) { shutdown(); return@post }
                val alert = when {
                    !saved -> Session.summary
                    !output.valid() -> Review.title(output)
                    output.optBoolean("changed") -> "出口 IP 已变化"
                    output.str("matches").contains("IP") -> "VPN 出口与直连参照重合"
                    Review.abuse(output) || (Review.risk(output) ?: -1) >= 76 -> "IP 风险信号需复核"
                    else -> ""
                }
                if (alert.isNotEmpty()) notifyUser(alert,true) else lastAlert = ""
                val message = "监控中 · 每 ${options.interval} 分钟 · ${if (saved) Review.title(output) else "请重试"}"
                notifyUser(message)
                Session.update()
                main.postDelayed(periodic,options.interval*60000L)
            }
        }
    }
    private fun shutdown(stop: Boolean = true) {
        if (active) {
            active = false
            epoch++
            main.removeCallbacksAndMessages(null)
            activeProbe?.cancel()
            activeProbe = null
            if (networkReady) runCatching { cm.unregisterNetworkCallback(callback) }
            networkReady = false
            worker.shutdownNow()
            Session.monitoring = false
            Session.running = false
            Session.update()
            stopForeground(STOP_FOREGROUND_REMOVE)
        }
        if (stop) stopSelf()
    }
    override fun onDestroy() { shutdown(stop = false); super.onDestroy() }
    override fun onBind(intent: Intent?): IBinder? = null
}
