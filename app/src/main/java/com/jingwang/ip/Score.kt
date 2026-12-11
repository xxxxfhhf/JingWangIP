package com.jingwang.ip

/** Local heuristic, deliberately unrelated to any platform's account risk model. */
object Score {
    fun reputation(abuseConfidence: Int?, flaggedAbuser: Boolean?): Int? {
        if (abuseConfidence == null || abuseConfidence !in 0..100 || flaggedAbuser == null) return null
        return ((100 - abuseConfidence) * 0.6 + (if (flaggedAbuser) 0 else 100) * 0.4).toInt()
    }
}
