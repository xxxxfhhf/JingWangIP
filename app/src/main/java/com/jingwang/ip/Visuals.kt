package com.jingwang.ip

import android.content.Context
import android.content.res.ColorStateList
import android.graphics.*
import android.graphics.drawable.GradientDrawable
import android.graphics.drawable.RippleDrawable
import android.view.*
import android.widget.*
import com.google.android.material.button.MaterialButton
import kotlin.math.roundToInt

internal val ink = Color.rgb(16,43,50)
internal val sub = Color.rgb(84,106,111)
internal val quiet = Color.rgb(103,124,129)
internal val rule = Color.rgb(229,236,237)
internal val mint = Color.rgb(114,244,202)
internal val teal = Color.rgb(0,109,90)
internal val pale = Color.rgb(223,247,238)
internal val gold = Color.rgb(160,87,7)
internal val red = Color.rgb(184,57,53)
internal val light = Color.rgb(183,215,213)
internal const val MATCH = ViewGroup.LayoutParams.MATCH_PARENT
internal const val WRAP = ViewGroup.LayoutParams.WRAP_CONTENT
internal fun Context.dp(n:Int) = (n*resources.displayMetrics.density).roundToInt()
internal fun Context.box(color:Int,r:Int=16) = GradientDrawable().apply {
    setColor(color)
    cornerRadius=dp(r).toFloat()
}
internal fun View.pad(h:Int,v:Int=h) = setPadding(context.dp(h),context.dp(v),context.dp(h),context.dp(v))
internal fun View.touch(block:()->Unit) {
    isFocusable=true
    setOnClickListener { block() }
    foreground=RippleDrawable(ColorStateList.valueOf(0x16057062),null,context.box(Color.WHITE))
}
internal fun Context.stack() = LinearLayout(this).apply { orientation=LinearLayout.VERTICAL }
internal fun Context.row() = LinearLayout(this).apply {
    orientation=LinearLayout.HORIZONTAL
    gravity=Gravity.CENTER_VERTICAL
}
internal fun <T:View> LinearLayout.place(v:T,w:Int=MATCH,h:Int=WRAP,top:Int=0,left:Int=0,weight:Float=0f):T {
    addView(v,LinearLayout.LayoutParams(if(w>0) context.dp(w) else w,if(h>0) context.dp(h) else h,weight).apply {
        topMargin=context.dp(top)
        marginStart=context.dp(left)
    })
    return v
}
internal fun <T:View> LinearLayout.fill(v:T,left:Int=0) = place(v,0,left=left,weight=1f)
internal fun Context.label(value:String,size:Int=14,color:Int=ink,bold:Boolean=false) = TextView(this).apply {
    text=value
    setTextColor(color)
    textSize=size.toFloat()
    includeFontPadding=false
    if (bold) setTypeface(Typeface.DEFAULT,Typeface.BOLD)
    setLineSpacing(dp(2).toFloat(),1.05f)
}
internal fun LinearLayout.line(value:String,size:Int=14,color:Int=ink,bold:Boolean=false,top:Int=0) =
    place(context.label(value,size,color,bold),top=top)
internal fun Context.symbol(icon:Int,tint:Int=teal) = ImageView(this).apply {
    setImageResource(icon)
    setColorFilter(tint)
    importantForAccessibility=View.IMPORTANT_FOR_ACCESSIBILITY_NO
}
internal fun LinearLayout.separator() { place(View(context).apply { setBackgroundColor(rule) },h=1) }
internal fun LinearLayout.pill(text:String,tint:Int=teal,bg:Int=pale) =
    place(context.label(text,12,tint,true).apply { pad(10,6); background=context.box(bg,20) },WRAP)
internal fun LinearLayout.group(gap:Int=12,inset:Int=16) =
    place(context.stack().apply { background=context.box(Color.WHITE,20); pad(inset,6) },top=gap)
internal fun LinearLayout.heading(text:String,extra:String="",tap:(()->Unit)?=null) {
    val r=place(context.row(),top=22)
    r.fill(context.label(text,17,ink,true))
    if(extra.isNotEmpty()) r.place(context.label(extra,12,if(tap==null) sub else teal),WRAP)
    if(tap!=null){
        r.place(context.symbol(R.drawable.ic_next),15,15,left=3)
        r.minimumHeight=context.dp(32)
        r.touch(tap)
    }
}
internal fun LinearLayout.datum(key:String,value:String,tint:Int=ink,action:(()->Unit)?=null) {
    val r=place(context.row().apply { minimumHeight=context.dp(42); pad(0,9) })
    r.place(context.label(key,14,sub),100)
    r.fill(context.label(value,14,tint,true).apply { gravity=Gravity.END },6)
    if(action!=null) {
        r.place(context.symbol(R.drawable.ic_next,quiet),16,16,left=4)
        r.minimumHeight=context.dp(48)
        r.touch(action)
    }
}
internal fun LinearLayout.note(message:String,top:Int=10) =
    line(message,12,sub,top=top).apply { setLineSpacing(context.dp(3).toFloat(),1.1f) }
internal fun Context.action(title:String,iconId:Int=0,primary:Boolean=false,dim:Boolean=false,doIt:()->Unit) =
    MaterialButton(this).apply {
        text=title
        isAllCaps=false
        textSize=15f
        letterSpacing=0f
        setTypeface(null,Typeface.BOLD)
        insetTop=0
        insetBottom=0
        minimumWidth=0
        minWidth=0
        minHeight=dp(48)
        cornerRadius=dp(15)
        pad(6,9)
        val fg=if (primary) ink else if(dim) Color.WHITE else teal
        setTextColor(fg)
        backgroundTintList=ColorStateList.valueOf(if(primary) mint else if(dim) Color.argb(38,224,255,249) else pale)
        rippleColor=ColorStateList.valueOf(Color.argb(40,8,79,70))
        elevation=0f
        stateListAnimator=null
        if(iconId!=0) {
            setIconResource(iconId)
            iconGravity=MaterialButton.ICON_GRAVITY_TEXT_START
            iconPadding=dp(6)
            iconSize=dp(18)
            iconTint=ColorStateList.valueOf(fg)
        }
        setOnClickListener { doIt() }
    }

// Original radar motif; its arcs are decorative and don't imply that a scan succeeded.
internal class Radar(ctx:Context):View(ctx) {
    private val p=Paint(Paint.ANTI_ALIAS_FLAG)
    private val shield=Path().apply {
        moveTo(52f,15f); lineTo(82f,26f); lineTo(82f,47f)
        cubicTo(82f,66f,70f,78f,52f,87f)
        cubicTo(34f,78f,22f,66f,22f,47f)
        lineTo(22f,26f);close()
    }
    private val trace=Path().apply {
        moveTo(12f,51f); lineTo(39f,51f); lineTo(47f,38f); lineTo(57f,62f)
        lineTo(64f,51f);lineTo(92f,51f)
    }
    override fun onDraw(c:Canvas) {
        val s=minOf(width,height)/104f
        c.scale(s,s)
        p.style=Paint.Style.STROKE
        p.strokeWidth=0.75f
        p.color=Color.argb(43,122,247,212)
        for (r in 40..50 step 5) c.drawCircle(52f,51f,r.toFloat(),p)
        p.style=Paint.Style.FILL
        p.color=0x2067f6c4
        c.drawPath(shield,p)
        p.style=Paint.Style.STROKE
        p.strokeJoin=Paint.Join.ROUND
        p.strokeCap=Paint.Cap.ROUND
        p.strokeWidth=2.5f
        p.color=mint
        c.drawPath(shield,p)
        p.color=Color.WHITE
        p.strokeWidth=3.3f
        c.drawPath(trace,p)
        p.style=Paint.Style.FILL
        p.color=mint
        c.drawCircle(88f,18f,3f,p)
        c.drawCircle(14f,84f,2f,p)
    }
}
internal class RiskChart @JvmOverloads constructor(ctx:Context,private val values:List<Int?> = emptyList()):View(ctx) {
    private val p=Paint(Paint.ANTI_ALIAS_FLAG)
    init {
        contentDescription="按时间从早到晚的风险值，满分 100，越低越好。"+values.joinToString { it?.toString() ?: "缺失" }
    }
    override fun onDraw(c:Canvas) {
        if(values.isEmpty()) return
        val unit=width.toFloat()/values.size
        val w=minOf(context.dp(16).toFloat(),unit*0.62f)
        val pad=context.dp(6).toFloat()
        p.color=rule
        for (i in 0..2) {
            val y=pad+(height-2*pad)*i/2
            c.drawLine(0f,y,width.toFloat(),y,p)
        }
        for ((i,v) in values.withIndex()) {
            val x=unit*(i+0.5f)
            val y=height-pad
            p.color=when { v==null -> rule; v>=76 -> red; v>=26 -> Color.rgb(224,155,63); else -> teal }
            if (v==null) c.drawCircle(x,y,context.dp(2).toFloat(),p)
            else c.drawRoundRect(x-w/2,y-maxOf(context.dp(3).toFloat(),v*(height-2*pad)/100),x+w/2,y,w/2,w/2,p)
        }
    }
}
