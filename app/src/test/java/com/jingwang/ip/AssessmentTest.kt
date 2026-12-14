package com.jingwang.ip

import org.json.JSONObject
import org.junit.Assert.*
import org.junit.Test

class AssessmentTest {
    private fun sample(n: Int? = 33, vpn: Boolean = true): JSONObject = JSONObject()
        .put("vpn",vpn).put("stable",true).put("ip","192.0.2.10").put("ipv4","192.0.2.10")
        .put("proxy",JSONObject().put("risk",n))
        .put("quality",Quality.samples(listOf(1093L)))
    private fun ready() = sample().put("resolver","192.0.2.1").put("ipv6","2001:db8::9")
    private fun baseline() = sample(vpn=false).put("ipv4","198.51.100.7").put("ip","198.51.100.7")
        .put("resolver","198.51.100.8").put("ipv6","2001:db8::3").put("time",12345L)

    @Test fun scoreAloneDoesNotIdentifyHostingOrAbuse() {
        val r=Assessment(sample())
        assertEquals("出口信誉待核实",r.headline)
        assertTrue(r.scoreExplanation.contains("无法确认"))
        assertTrue(r.abuseNote.contains("未知"))
        assertFalse(r.summary.contains("%"))
        assertEquals(Tone.UNKNOWN,r.protection.tone)
        assertTrue(r.protection.explanation.contains("DNS"))
        assertTrue(r.performance.explanation.contains("1.09 秒"))
        assertTrue(r.performance.next.contains("一次"))
    }
    @Test fun scoreWithHostingIsNotAnAbuseFinding() {
        val d=sample()
        d.child("proxy").put("hosting",true)
        val r=Assessment(d)
        assertEquals("有机房特征",r.integrity.title)
        assertEquals(Tone.NOTICE,r.integrity.tone)
        assertFalse(Review.abuse(d))
        assertFalse(r.abuseNote.contains("零举报"))
    }
    @Test fun lowRiskCantHidePositiveAbuse() {
        for(n in listOf(0,33,50,99)) {
            val d=sample(n)
            d.child("proxy").put("hosting",true).put("attacks",3)
            assertEquals(Tone.ALERT,Assessment(d).integrity.tone)
            assertTrue(Assessment(d).integrity.explanation.contains("3 次"))
        }
    }
    @Test fun reportsAreDisclosedEvenWithLowConfidence() {
        val d=sample(1).put("abuse",JSONObject().put("reports",2).put("abuse",1))
        assertEquals("有滥用线索",Assessment(d).integrity.title)
        assertTrue(Assessment(d).abuseNote.contains("2 次"))
    }
    @Test fun missingNeverCountsAsGood() {
        assertEquals(Tone.UNKNOWN,Assessment(sample(null)).integrity.tone)
        assertEquals(Tone.UNKNOWN,Assessment(sample(0)).integrity.tone)
        val d=sample(5).put("abuse",JSONObject().put("reports",0).put("abuse",0)).put("ipapi",JSONObject().put("abuser",false))
        assertEquals(Tone.CLEAR,Assessment(d).integrity.tone)
        assertEquals(Tone.UNKNOWN,Assessment(d).protection.tone)
    }
    @Test fun threeOfFiveExplainsRemainingRequests() {
        val tests=JSONObject()
        sites.keys.zip(listOf(200,204,200,302,403)).forEach { (site,code) -> tests.put(site,HttpResult(code).summary()) }
        val r=Assessment(sample().put("checks",tests))
        assertEquals("3 / 5 正常响应",r.siteSummary)
        assertTrue(r.siteNote.contains("GitHub 跳转"))
        assertTrue(r.siteNote.contains("Google 拒绝网页请求"))
        assertFalse(r.siteNote.contains("不可用"))
    }
    @Test fun directIPOverlapIsIndependentFromRisk() {
        val d=ready()
        Review.compare(d,baseline().put("ipv6",d.str("ipv6")))
        val r=Assessment(d)
        assertEquals("与直连相同",r.comparison("IPv6"))
        assertEquals("与直连不同",r.comparison("IPv4"))
        assertEquals(Tone.ALERT,r.protection.tone)
        assertEquals(33,r.score)
        assertFalse(d.toString().contains("198.51.100.7"))
    }
    @Test fun dnsOverlapAloneIsNotAConfirmedLeak() {
        val d=ready()
        Review.compare(d,baseline().put("resolver",d.str("resolver")))
        assertEquals(Tone.NOTICE,Assessment(d).protection.tone)
        assertTrue(Assessment(d).protection.next.contains("不能确证"))
    }
    @Test fun missingIpv6StaysPartial() {
        val d=ready()
        val ref=baseline()
        ref.remove("ipv6")
        Review.compare(d,ref)
        val r=Assessment(d)
        assertEquals(Tone.UNKNOWN,r.protection.tone)
        assertEquals("参照缺这一项",r.comparison("IPv6"))
        assertTrue(r.protection.explanation.contains("IPv6"))
    }
    @Test fun noReferenceAndOldRowsRemainUnknown() {
        val d=ready()
        assertEquals("旧记录未注明",Assessment(d).comparison("DNS"))
        Review.compare(d,null)
        assertEquals("未设直连参照",Assessment(d).comparison("DNS"))
        assertEquals(Tone.UNKNOWN,Assessment(d).protection.tone)
    }
    @Test fun noIntersectionDoesNotGuaranteeSecurity() {
        val d=ready()
        Review.compare(d,baseline())
        assertEquals("对照未见重合",Assessment(d).protection.title)
        assertTrue(Assessment(d).protection.next.contains("无法证明"))
        assertEquals(12345L,d.optLong("referenceAt"))
    }
    @Test fun disabledDnsAndMissingDnsAreDistinct() {
        assertEquals("采样已关闭",Assessment(sample().put("dnsEnabled",false)).dnsState)
        assertEquals("未测得",Assessment(sample()).dnsState)
        assertEquals("采样超时",Assessment(sample().put("resolverState","采样超时")).dnsState)
    }
    @Test fun invalidOrChangedNetworkNeverResurrectsScore() {
        val d=sample(1).put("stable",false).put("error","出口不稳定")
        val r=Assessment(d)
        assertNull(r.score)
        assertEquals("出口不稳定",r.headline)
        assertEquals(Tone.UNKNOWN,r.performance.tone)
    }
    @Test fun qualityIsIndependentOfAbuse() {
        val d=sample(1).put("quality",Quality.samples(listOf(50L,70L,55L)))
        val before=Assessment(d).integrity
        d.put("quality",Quality.samples(listOf(2020L,1880L,1900L)))
        assertEquals(before,Assessment(d).integrity)
        assertEquals(Tone.NOTICE,Assessment(d).performance.tone)
        d.put("icmp",Quality.ping("4 packets transmitted, 2 received, 50% packet loss"))
        assertEquals("部分未回包",Assessment(d).performance.title)
    }
    @Test fun directDoesNotMakeVpnClaim() {
        val d=sample(2,false)
        assertEquals("未识别到 VPN",Assessment(d).protection.title)
        assertEquals("未对照",Assessment(d).comparison("IPv4"))
    }
}
