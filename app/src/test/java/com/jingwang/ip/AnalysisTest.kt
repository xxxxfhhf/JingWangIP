package com.jingwang.ip

import org.json.JSONObject
import org.junit.Assert.*
import org.junit.Test

class AnalysisTest {
    private fun sample(ip:String="8.8.8.8",vpn:Boolean=true) =
        JSONObject().put("ip",ip).put("ipv4",ip).put("stable",true).put("vpn",vpn)
    private fun parse(source:String, json:String, ip:String="8.8.8.8") =
        Evidence.parse(source,ip,HttpResult(200,json))

    @Test fun filterNonPublicAndMalformed() {
        for (s in listOf("0.0.0.0","999.1.2.3","1..3.4","192.168.1.2","127.0.0.1","100.65.0.3","10.0.0.1","01.2.3.4","198.18.0.2","::","::1","fe80::2","2001:db8::1","::ffff:10.0.0.1","<html>","8.8.8.8:443")) assertNull(s,Address.public(s))
    }
    @Test fun publicFamilies() {
        assertEquals("8.8.8.8",Address.public(" 8.8.8.8\n",4))
        assertNull(Address.public("8.8.8.8",6))
        assertNull(Address.public("2606:4700::1111",4))
        assertEquals("2606:4700::1111",Address.public("2606:4700:0:0:0:0:0:1111",6))
    }
    @Test fun invalidAndForeignResponses() {
        assertFalse(parse("proxy","""{"status":"ok","1.1.1.1":{"risk":0}}""").optBoolean("ok"))
        assertFalse(parse("ipapi","""{"ip":"8.8.4.4","is_abuser":false}""").optBoolean("ok"))
        assertFalse(parse("abuse","""{"data":{"ipAddress":"1.1.1.1","abuseConfidenceScore":0}}""").optBoolean("ok"))
        assertFalse(parse("proxy","<html>not JSON</html>").optBoolean("ok"))
        assertFalse(parse("abuse","""{"data":{"ipAddress":"8.8.8.8","abuseConfidenceScore":101}}""").optBoolean("ok"))
    }
    @Test fun supportsKeylessAndFullSchemas() {
        val simple = parse("ipapi","""{"ip":"8.8.8.8","company":"Example","asn":"AS12 Example","city":"Paris","country":"France"}""")
        assertEquals("Example",simple.str("org"))
        assertEquals("AS12",simple.str("asn"))
        assertNull(simple.flag("abuser"))
        val full = parse("ipapi","""{"ip":"8.8.8.8","company":{"name":"Test"},"asn":{"asn":12},"location":{"country":"Japan"},"is_abuser":false}""")
        assertEquals("Test",full.str("org"))
        assertEquals("AS12",full.str("asn"))
        assertEquals(false,full.flag("abuser"))
    }
    @Test fun riskIsNotProofOfAbuse() {
        val p = parse("proxy","""{"status":"ok","8.8.8.8":{"risk":50,"detections":{"vpn":true,"hosting":true},"attack_history":{}}}""")
        val d = sample().put("proxy",p)
        assertEquals(50,Review.risk(d))
        assertFalse(Review.abuse(d))
        assertNull(Review.reputation(d))
        assertEquals("带 VPN 标记",Review.title(d))
        assertNull(Review.risk(d.put("stable",false)))
    }
    @Test fun actualNestedRiskAndLocation() {
        val p = parse("proxy","""{"status":"ok","8.8.8.8":{"network":{"asn":"AS12","provider":"Example"},"location":{"country_code":"DE","city_name":"Berlin"},"detections":{"risk":41,"vpn":true},"attack_history":null}}""")
        assertEquals(41,p.percent("risk"))
        assertEquals("Berlin",p.str("city"))
        assertTrue(p.str("country").isNotEmpty())
        assertTrue(p.isNull("attacks"))
        val zero = parse("proxy","""{"status":"ok","8.8.8.8":{"detections":{"risk":0}}}""")
        assertEquals(0,zero.percent("risk"))
    }
    @Test fun missingNestedRiskAndName() {
        val p = parse("proxy","""{"status":"ok","8.8.8.8":{"network":{"provider":"Example"},"detections":{"risk":null,"vpn":false}}}""")
        assertNull(p.percent("risk"))
        assertEquals("未返回风险分",p.str("state"))
    }
    @Test fun historyMatters() {
        val p = parse("proxy","""{"status":"warning","8.8.8.8":{"risk":15,"attack_history":{"login_attempt":2,"spam":3}}}""")
        assertEquals(5,p.optInt("attacks"))
        assertTrue(Review.abuse(sample().put("proxy",p)))
        assertEquals("发现风险信号",Review.title(sample().put("proxy",p)))
    }
    @Test fun neverFillMissingRiskWithZero() {
        for (v in listOf("null","-1","101","0.3","false","\"0\"")) {
            val p = parse("proxy","""{"status":"ok","8.8.8.8":{"risk":$v,"detections":{"vpn":false}}}""")
            assertNull(Review.risk(sample().put("proxy",p)))
        }
        assertEquals(0,Review.risk(sample().put("proxy",parse("proxy","""{"status":"ok","8.8.8.8":{"risk":0}}"""))))
    }
    @Test fun rateLimitsAndRedirects() {
        assertEquals("请求限流",Evidence.parse("proxy","8.8.8.8",HttpResult(429)).str("state"))
        assertEquals("重定向",HttpResult(302).state())
        assertEquals("拒绝请求",HttpResult(403).state())
        assertEquals("TLS 失败",HttpResult(0,error="TLS 失败").state())
    }
    @Test fun compareLikeFamilies() {
        val a = sample().put("ipv6","2606:4700::1")
        assertFalse(Review.changed(null,a))
        assertFalse(Review.changed(a,sample()))
        assertFalse(Review.changed(a,sample("1.1.1.1").put("stable",false)))
        assertTrue(Review.changed(a,sample("1.1.1.1")))
        assertTrue(Review.changed(a,sample().put("ipv6","2606:4700::2")))
    }
    @Test fun compareDirectOnly() {
        val a = sample(vpn=false).put("resolver","8.8.4.4")
        val b = sample().put("resolver","8.8.4.4")
        assertEquals(listOf("IPv4","DNS"),Review.matches(b,a))
        assertTrue(Review.matches(b,b).isEmpty())
        assertTrue(Review.matches(a,a).isEmpty())
        assertTrue(Review.matches(b.put("stable",false),a).isEmpty())
    }
    @Test fun measureQuality() {
        val q = Quality.samples(listOf(70L,30L,50L))
        assertEquals(50,q.optInt("latency"))
        assertEquals(30,q.optInt("jitter"))
        assertTrue(Quality.samples(listOf(50,-1,60)).isNull("jitter"))
        assertTrue(Quality.samples(listOf(-1)).isNull("latency"))
    }
    @Test fun blockedIcmpIsUnknown() {
        assertTrue(Quality.ping("4 packets transmitted, 0 received, 100% packet loss").isNull("loss"))
        assertTrue(Quality.ping("Permission denied").isNull("loss"))
        assertEquals(25,Quality.ping("4 packets transmitted, 3 packets received, 25% packet loss").optInt("loss"))
        assertEquals(0,Quality.ping("4 packets transmitted, 4 received").optInt("loss"))
    }
}
