package com.jingwang.ip
import org.junit.Assert.*
import org.junit.Test
class ScoreTest {
    @Test fun unknownNotPerfect() { assertNull(Score.reputation(null,false)); assertNull(Score.reputation(0,null)); assertNull(Score.reputation(-1,false)) }
    @Test fun scoring() { assertEquals(100,Score.reputation(0,false)); assertEquals(0,Score.reputation(100,true)); assertEquals(40,Score.reputation(100,false)); assertEquals(60,Score.reputation(0,true)) }
}
