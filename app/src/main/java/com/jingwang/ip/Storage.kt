package com.jingwang.ip

import android.content.Context
import android.content.SharedPreferences
import android.database.sqlite.SQLiteDatabase
import android.database.sqlite.SQLiteOpenHelper
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import android.util.Base64
import org.json.JSONObject
import java.security.KeyStore
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec

internal val Context.options: SharedPreferences get() = getSharedPreferences("net",Context.MODE_PRIVATE)
internal val SharedPreferences.interval: Int get() = getInt("minutes",5).takeIf { it in listOf(5,15,30,60) } ?: 5
internal fun SharedPreferences.reference(): JSONObject? =
    getString("reference",null)?.let { runCatching { JSONObject(it) }.getOrNull() }

// Secret material never goes into a report, logs or a URL. Only request it on a worker thread.
internal object Secrets {
    private const val alias = "jingwang.monitor.v1"
    @Synchronized private fun key(create: Boolean): SecretKey {
        val store = KeyStore.getInstance("AndroidKeyStore").apply { load(null) }
        (store.getKey(alias,null) as? SecretKey)?.let { return it }
        check(create)
        val gen = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES,"AndroidKeyStore")
        gen.init(KeyGenParameterSpec.Builder(alias, KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT)
            .setKeySize(256).setBlockModes(KeyProperties.BLOCK_MODE_GCM)
            .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE).build())
        return gen.generateKey()
    }
    fun save(prefs: SharedPreferences, changes: Map<String,String>) {
        val editor = prefs.edit()
        changes.forEach { (name,value) ->
            val field = "secret_$name"
            if (value.isBlank()) editor.remove(field)
            else {
                require(value.length <= 512 && value.all { it.code in 33..126 })
                val cipher = Cipher.getInstance("AES/GCM/NoPadding")
                cipher.init(Cipher.ENCRYPT_MODE,key(true))
                cipher.updateAAD(field.toByteArray())
                val data = cipher.iv + cipher.doFinal(value.toByteArray())
                editor.putString(field,Base64.encodeToString(data,Base64.NO_WRAP))
            }
        }
        check(editor.putLong("revision",System.currentTimeMillis()).commit())
    }
    fun read(prefs: SharedPreferences, name: String): String {
        val field = "secret_$name"
        val data = prefs.getString(field,null)?.let { Base64.decode(it,Base64.NO_WRAP) } ?: return ""
        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        cipher.init(Cipher.DECRYPT_MODE,key(false),GCMParameterSpec(128,data,0,12))
        cipher.updateAAD(field.toByteArray())
        return String(cipher.doFinal(data,12,data.size-12),Charsets.UTF_8)
    }
}

internal class Ledger private constructor(ctx: Context): SQLiteOpenHelper(ctx,"reports.db",null,1) {
    override fun onCreate(db: SQLiteDatabase) {
        db.execSQL("CREATE TABLE history (id INTEGER PRIMARY KEY, status INTEGER NOT NULL, data TEXT NOT NULL)")
    }
    override fun onUpgrade(db: SQLiteDatabase, from: Int, to: Int) = Unit
    fun recent(count: Int = 100, validOnly: Boolean = false): List<JSONObject> {
        val rows = mutableListOf<JSONObject>()
        readableDatabase.query("history", arrayOf("data"),if (validOnly) "status=1" else null,
            null,null,null,"id DESC",count.coerceIn(1,100).toString()).use { cursor ->
            while (cursor.moveToNext()) runCatching { JSONObject(cursor.getString(0)) }.getOrNull()?.let(rows::add)
        }
        return rows
    }
    @Synchronized fun add(d: JSONObject) {
        val db = writableDatabase
        db.beginTransaction()
        try {
            db.execSQL("INSERT INTO history(status,data) VALUES(?,?)",arrayOf(if (d.valid()) 1 else 0,d.toString()))
            db.execSQL("DELETE FROM history WHERE id <= (SELECT id FROM history ORDER BY id DESC LIMIT 1 OFFSET 100)")
            db.setTransactionSuccessful()
        } finally { db.endTransaction() }
    }
    @Synchronized fun clear() { writableDatabase.delete("history",null,null) }
    companion object {
        @Volatile private var instance: Ledger? = null
        fun get(ctx: Context) = instance ?: synchronized(this) {
            instance ?: Ledger(ctx.applicationContext).also { instance = it }
        }
    }
}
