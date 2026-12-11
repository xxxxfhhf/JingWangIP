package com.jingwang.ip

import android.app.*
import android.content.*
import android.net.*
import android.os.*
import org.json.JSONArray
import org.json.JSONObject
import java.util.concurrent.Executors

class MonitorService : Service() {
    private val handler = Handler(Looper.getMainLooper())
    private val worker = Executors.newSingleThreadExecutor()
    private val prefs by lazy { getSharedPreferences("net",MODE_PRIVATE) }
    private val cm by lazy { getSystemService(ConnectivityManager::class.java) }
    private val nm by lazy { getSystemService(NotificationManager::class.java) }
    private var running = false; private var pending = false; private var continuous = false; private var alive = true; private var generation = 0
    private val periodic = Runnable { request(false) }
    private val changed = Runnable { if (continuous) request(false) }
    private val callback = object : ConnectivityManager.NetworkCallback() {
        override fun onAvailable(network: Network) = schedule()
        override fun onLost(network: Network) = schedule()
        override fun onCapabilitiesChanged(network: Network, caps: NetworkCapabilities) = schedule()
        private fun schedule() { handler.post { if (continuous) { generation++; handler.removeCallbacks(changed); handler.postDelayed(changed,2000) } } }
    }
    override fun onCreate() {
        super.onCreate()
        nm.createNotificationChannel(NotificationChannel("monitor","网络监控",NotificationManager.IMPORTANCE_LOW))
        nm.createNotificationChannel(NotificationChannel("alert","网络异常",NotificationManager.IMPORTANCE_DEFAULT))
        cm.registerDefaultNetworkCallback(callback)
    }
    private fun notification(message: String, channel: String = "monitor"): Notification {
        val open = PendingIntent.getActivity(this,0,Intent(this,MainActivity::class.java),PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT)
        val stop = PendingIntent.getService(this,1,Intent(this,MonitorService::class.java).setAction("stop"),PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT)
        return Notification.Builder(this,channel).setSmallIcon(android.R.drawable.ic_menu_info_details).setContentTitle("净网 IP").setContentText(message).setContentIntent(open).setOngoing(channel == "monitor").addAction(Notification.Action.Builder(android.R.drawable.ic_menu_close_clear_cancel,"停止监控",stop).build()).build()
    }
    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        if (intent?.action == "stop") { stopSelf(); return START_NOT_STICKY }
        if (!prefs.getBoolean("consent",false)) { stopSelf(); return START_NOT_STICKY }
        continuous = intent?.action == "monitor" || continuous
        startForeground(1,notification("正在检测网络…"))
        prefs.edit().putBoolean("monitoring",continuous).apply()
        request(intent?.action == "scan")
        return START_NOT_STICKY
    }
    private fun request(deep: Boolean) {
        if (!alive) return
        if (running) { pending = true; return }
        running = true; handler.removeCallbacks(periodic)
        prefs.edit().putBoolean("busy",true).apply()
        val startGeneration = generation
        worker.execute {
            val data = runCatching { Probe.scan(this,deep) }.getOrElse { JSONObject().put("time",System.currentTimeMillis()).put("error","检测失败，请重试") }
            handler.post {
                if (!alive) return@post
                running = false
                if (startGeneration != generation) { pending = true }
                else {
                    val previous = runCatching { JSONObject(prefs.getString("latest","{}").orEmpty()) }.getOrDefault(JSONObject())
                    val history = runCatching { JSONArray(prefs.getString("history","[]").orEmpty()) }.getOrDefault(JSONArray())
                    val next = JSONArray().put(data)
                    for (i in 0 until minOf(history.length(),99)) next.put(history.get(i))
                    prefs.edit().putString("latest",data.toString()).putString("history",next.toString()).putBoolean("busy",false).apply()
                    val ip = data.optString("ip"); val old = previous.optString("ip")
                    val alert = when { !data.optBoolean("stable") -> "网络变化或检测失败"; previous.optBoolean("vpn") && !data.optBoolean("vpn") -> "VPN 已断开或不再是应用默认网络"; ip.isBlank() -> "公网 IP 未测得"; old.isNotBlank() && old != ip -> "出口 IP 已变化"; else -> null }
                    if (continuous && alert != null) nm.notify(2,notification(alert,"alert"))
                    nm.notify(1,notification(if (ip.isBlank()) "IP 未测得" else "出口 IP：$ip"))
                }
                if (pending) { pending = false; request(false) }
                else if (continuous) handler.postDelayed(periodic,5*60*1000L) else stopSelf()
            }
        }
    }
    override fun onDestroy() {
        alive = false; continuous = false; handler.removeCallbacksAndMessages(null); runCatching { cm.unregisterNetworkCallback(callback) }; worker.shutdownNow()
        prefs.edit().putBoolean("monitoring",false).putBoolean("busy",false).apply(); stopForeground(STOP_FOREGROUND_REMOVE); super.onDestroy()
    }
    override fun onBind(intent: Intent?): IBinder? = null
}
