using System;
using System.Collections.Generic;
using System.ComponentModel;
using System.Diagnostics;
using System.Drawing;
using System.Drawing.Drawing2D;
using System.Drawing.Imaging;
using System.IO;
using System.Runtime.InteropServices;
using System.Windows.Forms;

namespace AGDNS {

 public static class Branding {
  [DllImport("user32.dll")]static extern bool DestroyIcon(IntPtr h);
  public static void DrawLogo(Graphics g,float x,float y,float s,bool active)=>DrawLogo(g,x,y,s,active?1f:0f,-1f);
  // act: 0 = off (grey) .. 1 = on (colour). orbit >= 0: angle of the satellite that runs along the orbit while an operation is in progress.
  // px: the size the mark is finally shown at (a supersampled render draws at s = px * factor); stroke weights follow px so small icons stay legible.
  public static void DrawLogo(Graphics g,float x,float y,float s,float act,float orbit,float px=0,bool tileVisible=true){
   if(g==null||!float.IsFinite(x)||!float.IsFinite(y)||!float.IsFinite(s)||s<=0)return;
   if(!float.IsFinite(px)||px<=0)px=s;
   act=!float.IsFinite(act)?0f:Math.Clamp(act,0f,1f);
   if(!float.IsFinite(orbit))orbit=-1f;
   GraphicsState saved;
   try{saved=g.Save();}catch(Exception ex) when(ex is ArgumentException||ex is ExternalException){return;}
   try{
    g.SmoothingMode=SmoothingMode.AntiAlias;g.PixelOffsetMode=PixelOffsetMode.HighQuality;
    var tile=new RectangleF(x+s*.03f,y+s*.03f,s*.94f,s*.94f);
    if(tileVisible&&tile.Width>0&&tile.Height>0)using(var path=Theme.Round(tile,s*.206f))
    using(var fill=new LinearGradientBrush(tile,Color.FromArgb(36,41,66),Color.FromArgb(8,9,15),90f)){
     g.FillPath(fill,path);using(var pen=new Pen(Color.FromArgb(55,68,79),Math.Max(.6f,s/256)))g.DrawPath(pen,path);
    }
    // Exact polygon geometry from the visual-brand SVG, in its 224-unit construction space.
    g.TranslateTransform(x+s/2,y+s/2);g.ScaleTransform(s*.8f/256,s*.8f/256);g.TranslateTransform(-112,-100);
    bool micro=px<=20;
    using(var mark=new GraphicsPath()){
     mark.AddPolygon(micro?new[]{new PointF(92,22),new PointF(116,22),new PointF(56,178),new PointF(34,178)}:new[]{new PointF(96,22),new PointF(108,22),new PointF(52,178),new PointF(38,178)});
     mark.AddPolygon(micro?new[]{new PointF(104,22),new PointF(132,22),new PointF(194,178),new PointF(150,178)}:new[]{new PointF(102,22),new PointF(122,22),new PointF(184,178),new PointF(158,178)});
     using(var ring=new GraphicsPath()){
      ring.AddEllipse(-92,-34,184,68);
      using(var matrix=new Matrix()){matrix.Rotate(16);matrix.Translate(112,112,MatrixOrder.Append);ring.Transform(matrix);}
      using(var gradient=new LinearGradientBrush(new PointF(23.56f,86.64f),new PointF(200.44f,137.36f),Theme.Mix(Color.FromArgb(112,120,140),Color.FromArgb(84,152,255),act),Theme.Mix(Color.FromArgb(144,149,160),Theme.Orange,act)))
      using(var pen=new Pen(gradient,13)){
       if(!micro){
        GraphicsState clip=null;
        try{
         clip=g.Save();
         using(var exclusion=(GraphicsPath)mark.Clone())
         using(var gap=new Pen(Color.Black,8)){exclusion.Widen(gap);g.SetClip(exclusion,CombineMode.Exclude);g.DrawPath(pen,ring);}
        }catch(Exception ex) when(ex is ArgumentException||ex is ExternalException){
         try{if(clip!=null)g.Restore(clip);clip=null;}catch{}
         try{g.DrawPath(pen,ring);}catch(Exception ex2) when(ex2 is ArgumentException||ex2 is ExternalException){}
        }finally{
         if(clip!=null)try{g.Restore(clip);}catch{}
        }
       }
       using(var ink=new SolidBrush(Theme.Mix(Color.FromArgb(168,174,188),Color.White,act)))g.FillPath(ink,mark);
       if(micro){using(var ink=new SolidBrush(Theme.Mix(Color.FromArgb(168,174,188),Color.White,act)))g.FillRectangle(ink,66,110,86,13);}
       else{
        // Front half, including the dark separation around the interwoven orbit.
        var front=g.Save();
        try{g.TranslateTransform(112,112);g.RotateTransform(16);using(var gap=new Pen(Theme.Bg,21))g.DrawArc(gap,-92,-34,184,68,0,180);}
        finally{try{g.Restore(front);}catch{}}
        using(var arc=new GraphicsPath()){
         arc.AddArc(-92,-34,184,68,0,180);using(var matrix=new Matrix()){matrix.Rotate(16);matrix.Translate(112,112,MatrixOrder.Append);arc.Transform(matrix);}g.DrawPath(pen,arc);
        }
        if(orbit>=0){double a=orbit;float ox=(float)(92*Math.Cos(a)),oy=(float)(34*Math.Sin(a));var moving=g.Save();try{g.TranslateTransform(112,112);g.RotateTransform(16);using(var dot=new SolidBrush(Theme.Orange))g.FillEllipse(dot,ox-7,oy-7,14,14);}finally{try{g.Restore(moving);}catch{}}}
       }
      }
     }
    }
   }catch(Exception ex) when(ex is ArgumentException||ex is ExternalException){
    // Transient GDI+ failure during RDP/Secure Desktop transitions; skip frame cleanly.
   }finally{
    try{g.Restore(saved);}catch{}
   }
  }

  // The Telegram mark for the contact rows: a blue disc with the white paper plane.
  public static void DrawTelegram(Graphics g,RectangleF r){
   if(r.Width<=0||r.Height<=0)return;
   var old=g.SmoothingMode;g.SmoothingMode=SmoothingMode.AntiAlias;
   using(var br=new LinearGradientBrush(r,Color.FromArgb(55,174,226),Color.FromArgb(30,150,200),LinearGradientMode.Vertical))g.FillEllipse(br,r);
   PointF P(float x,float y)=>new PointF(r.X+r.Width*x,r.Y+r.Height*y);
   using(var plane=new GraphicsPath()){
    plane.AddPolygon(new[]{P(.225f,.49f),P(.735f,.285f),P(.655f,.715f),P(.505f,.6f),P(.425f,.675f),P(.415f,.55f),P(.66f,.355f),P(.37f,.525f)});
    using(var w=new SolidBrush(Color.White))g.FillPath(w,plane);
   }
   using(var fold=new SolidBrush(Color.FromArgb(200,222,240)))g.FillPolygon(fold,new[]{P(.415f,.55f),P(.425f,.675f),P(.505f,.6f)});
   g.SmoothingMode=old;
  }
  // Small sizes are drawn four times larger and reduced with a bicubic filter: thin strokes and the round ends come out clean instead of stair-stepped.
  public static Bitmap Render(int size,bool active)=>Render(size,active?1f:0f,-1f);
  public static Bitmap Render(int size,float act,float orbit){
   if(size<=0)size=1;
   act=!float.IsFinite(act)?0f:Math.Clamp(act,0f,1f);
   if(!float.IsFinite(orbit))orbit=-1f;
   int f=size<=64?4:size<=160?2:1;
   Bitmap b=null;
   try{
    b=new Bitmap(size,size,PixelFormat.Format32bppArgb);
    using(var big=new Bitmap(size*f,size*f,PixelFormat.Format32bppPArgb)){
     using(var g=Graphics.FromImage(big)){g.Clear(Color.Transparent);DrawLogo(g,0,0,size*f,act,orbit,size);}
     using(var g=Graphics.FromImage(b)){g.Clear(Color.Transparent);g.InterpolationMode=InterpolationMode.HighQualityBicubic;g.PixelOffsetMode=PixelOffsetMode.HighQuality;g.CompositingQuality=CompositingQuality.HighQuality;
      using(var ia=new ImageAttributes()){ia.SetWrapMode(WrapMode.TileFlipXY);g.DrawImage(big,new Rectangle(0,0,size,size),0,0,big.Width,big.Height,GraphicsUnit.Pixel,ia);}}
    }
    return b;
   }catch(Exception ex) when(ex is ArgumentException||ex is ExternalException){
    try{b?.Dispose();}catch{}
    return new Bitmap(Math.Max(1,size),Math.Max(1,size),PixelFormat.Format32bppArgb);
   }catch{
    try{b?.Dispose();}catch{}
    throw;
   }
  }
  public static Icon ToIcon(int size,bool active){
   using(var b=Render(size,active)){IntPtr h=b.GetHicon();try{return (Icon)Icon.FromHandle(h).Clone();}finally{DestroyIcon(h);}}
  }
  // Every size Windows asks for at 100-200 % scaling (title bar, taskbar, Alt+Tab, Explorer), so it never has to stretch a neighbour.
  public static readonly int[] IconSizes={16,20,24,32,40,48,64,256};
  // The window icon: one Icon with all sizes, Windows picks the right one for each place.
  public static Icon IconSet(bool active){using(var ms=new MemoryStream(IcoBytes(active)))return new Icon(ms);}
  // ICO file: 32-bit DIB frames up to 64 px (read by every Windows API), PNG for 256 px.
  public static byte[] IcoBytes(bool active=true){
   var frames=new List<byte[]>();
   foreach(int sz in IconSizes)using(var b=Render(sz,active)){
    if(sz>=256){using(var ms=new MemoryStream()){b.Save(ms,ImageFormat.Png);frames.Add(ms.ToArray());}continue;}
    frames.Add(Dib(b));
   }
   using(var o=new MemoryStream())using(var w=new BinaryWriter(o)){
    w.Write((short)0);w.Write((short)1);w.Write((short)IconSizes.Length);int offset=6+16*IconSizes.Length;
    for(int i=0;i<IconSizes.Length;i++){int sz=IconSizes[i];w.Write((byte)(sz>=256?0:sz));w.Write((byte)(sz>=256?0:sz));w.Write((byte)0);w.Write((byte)0);w.Write((short)1);w.Write((short)32);w.Write(frames[i].Length);w.Write(offset);offset+=frames[i].Length;}
    foreach(var p in frames)w.Write(p);
    w.Flush();return o.ToArray();
   }
  }
  static byte[] Dib(Bitmap b){
   int n=b.Width,maskStride=(n+31)/32*4;
   using(var o=new MemoryStream())using(var w=new BinaryWriter(o)){
    w.Write(40);w.Write(n);w.Write(n*2);w.Write((short)1);w.Write((short)32);w.Write(0);w.Write(n*n*4+maskStride*n);w.Write(0);w.Write(0);w.Write(0);w.Write(0);
    var data=b.LockBits(new Rectangle(0,0,n,n),ImageLockMode.ReadOnly,PixelFormat.Format32bppArgb);
    try{var row=new byte[n*4];for(int yy=n-1;yy>=0;yy--){Marshal.Copy(IntPtr.Add(data.Scan0,yy*data.Stride),row,0,row.Length);w.Write(row);}}
    finally{b.UnlockBits(data);}
    w.Write(new byte[maskStride*n]);   // AND mask unused: the alpha channel carries the shape
    w.Flush();return o.ToArray();
   }
  }
 }

 internal enum LogoBadge{None,Off,Applied,Verified,Warning,Error}

 internal sealed partial class LogoBox:Surface{
  readonly Anim act;readonly ColorAnim badgeFillA;readonly Anim ringPulse;bool spinning;float angle;long last;LogoBadge badge=LogoBadge.None;
  Bitmap cachedBmp;int cachedSz=-1;float cachedAct=-1f;
  [Browsable(false),DesignerSerializationVisibility(DesignerSerializationVisibility.Hidden)]public Color BadgeCutout{get;set;}=Color.Empty;
  static Color BadgeFillOf(LogoBadge b)=>b switch{
   LogoBadge.Verified=>Theme.GreenSolid,
   LogoBadge.Applied=>Theme.Accent,
   LogoBadge.Warning=>Theme.AmberSolid,
   LogoBadge.Error=>Theme.Danger,
   _=>Theme.Raised
  };
  [Browsable(false),DesignerSerializationVisibility(DesignerSerializationVisibility.Hidden)]public LogoBadge Badge{get=>badge;set{if(badge!=value){bool fromNone=badge==LogoBadge.None;badge=value;if(value!=LogoBadge.None)badgeFillA.To(BadgeFillOf(value),fromNone);if(value!=LogoBadge.None&&RingPulseAllowed()){ringPulse.To(0f,true);ringPulse.To(1f);}Invalidate();}}}
  // O7-03 one-shot light pass inside the ring: full mode only, visible window, not on battery, animations on.
  partial void OverridePulsePowerForTests(ref PowerLineStatus power);
  bool RingPulseAllowed(){
   if(!Motion.Enabled||!Visible||FindForm()?.WindowState==FormWindowState.Minimized)return false;
   var power=SystemInformation.PowerStatus.PowerLineStatus;
   OverridePulsePowerForTests(ref power);
   return power!=PowerLineStatus.Offline;
  }

  public LogoBox(){act=new Anim(this,0f,Theme.StatusMs);badgeFillA=new ColorAnim(this,Theme.Raised,Theme.StatusMs);ringPulse=new Anim(this,0f,800);}
  protected override void Dispose(bool disposing){if(disposing){cachedBmp?.Dispose();cachedBmp=null;}base.Dispose(disposing);}
  [Browsable(false),DesignerSerializationVisibility(DesignerSerializationVisibility.Hidden)]public bool Active{get=>act.Target>0.5f;set=>act.To(value?1f:0f);}
  [Browsable(false),DesignerSerializationVisibility(DesignerSerializationVisibility.Hidden)]public bool Spinning{get=>spinning;set{if(spinning==value)return;spinning=value;if(value&&Motion.Enabled){last=Stopwatch.GetTimestamp();Motion.Run(Spin);}Invalidate();}}
  bool Spin(){
   if(IsDisposed||!spinning||!Motion.Enabled||!Visible||FindForm()?.WindowState==FormWindowState.Minimized){Invalidate();return false;}
   long now=Stopwatch.GetTimestamp();angle+=(float)((now-last)*Math.PI*2/1.5/Stopwatch.Frequency);last=now;
   if(angle>Math.PI*2)angle-=(float)(Math.PI*2);
   Invalidate();return true;
  }
  protected override void OnVisibleChanged(EventArgs e){base.OnVisibleChanged(e);if(Visible&&spinning&&Motion.Enabled){last=Stopwatch.GetTimestamp();Motion.Run(Spin);}}
  protected override void OnPaint(PaintEventArgs e){
   int sz=Math.Min(Width,Height);if(sz<=0)return;
   float o=spinning?(Motion.Enabled?angle:2.3f):-1f;
   int pad=badge==LogoBadge.None?0:Math.Max(2,(int)Math.Round(sz*0.07f));
   int markSz=Math.Max(1,sz-pad);
   int ox=(Width-sz)/2,oy=(Height-sz)/2;
   if(markSz>=80){Branding.DrawLogo(e.Graphics,ox,oy,markSz,act.Value,o);}
   else if(!spinning){
    if(cachedBmp==null||cachedSz!=markSz||Math.Abs(cachedAct-act.Value)>0.005f){
     cachedBmp?.Dispose();
     cachedBmp=Branding.Render(markSz,act.Value,-1f);
     cachedSz=markSz;cachedAct=act.Value;
    }
    var g=e.Graphics;g.InterpolationMode=InterpolationMode.NearestNeighbor;g.PixelOffsetMode=PixelOffsetMode.Half;g.DrawImage(cachedBmp,new Rectangle(ox,oy,markSz,markSz));
   }else{
    // spinning small marks go through the supersampled render, drawn 1:1
    using(var b=Branding.Render(markSz,act.Value,o)){var g=e.Graphics;g.InterpolationMode=InterpolationMode.NearestNeighbor;g.PixelOffsetMode=PixelOffsetMode.Half;g.DrawImage(b,new Rectangle(ox,oy,markSz,markSz));}
   }
   // O7-03: one-shot light pass along the ring (quantized to 20 FPS over the 800 ms sweep).
   float pulse=ringPulse.Value;
   if(pulse>0f&&pulse<1f){
    float q=(float)(Math.Floor(pulse*16)/16.0);
    var g=e.Graphics;var savedPulse=g.Save();
    g.TranslateTransform(ox+markSz/2f,oy+markSz/2f);g.ScaleTransform(markSz*.8f/256,markSz*.8f/256);g.TranslateTransform(-112,-100);
    g.TranslateTransform(112,112);g.RotateTransform(16);
    using(var pen=new Pen(Color.FromArgb((int)(200*(1f-q)),Color.White),13)){g.DrawArc(pen,-92,-34,184,68,-90+360*q,70);}
    g.Restore(savedPulse);
   }
   if(badge!=LogoBadge.None){
    var g=e.Graphics;var sm=g.SmoothingMode;g.SmoothingMode=SmoothingMode.AntiAlias;
    float d=Math.Max(14f,sz*0.30f);
    float bx=ox+sz-d-1f,by=oy+sz-d-1f;
    Color fill=badgeFillA.Value;
    Color rim=badge==LogoBadge.Off?Theme.BorderStrong:Theme.Mix(fill,Color.White,.25f);
    Color cutColor=BadgeCutout!=Color.Empty?BadgeCutout:Color.FromArgb(140,Theme.Bg);
    using(var cut=new SolidBrush(cutColor))g.FillEllipse(cut,bx-2f,by-2f,d+4f,d+4f);
    using(var br=new SolidBrush(fill))g.FillEllipse(br,bx,by,d,d);
    using(var pen=new Pen(rim,1f))g.DrawEllipse(pen,bx,by,d,d);
    float cx=bx+d/2f,cy=by+d/2f,u=d/16f;
    Color glyph=badge==LogoBadge.Off?Theme.Muted:Color.White;
    using(var gp=new Pen(glyph,Math.Max(1.4f,d*0.11f)){StartCap=LineCap.Round,EndCap=LineCap.Round,LineJoin=LineJoin.Round}){
     if(badge==LogoBadge.Verified){
      g.DrawLines(gp,new[]{new PointF(cx-3.4f*u,cy+0.2f*u),new PointF(cx-0.8f*u,cy+2.8f*u),new PointF(cx+3.6f*u,cy-2.4f*u)});
     }else if(badge==LogoBadge.Applied){
      using(var dot=new SolidBrush(glyph))g.FillEllipse(dot,cx-2.4f*u,cy-2.4f*u,4.8f*u,4.8f*u);
     }else if(badge==LogoBadge.Warning){
      g.DrawLine(gp,cx,cy-3.4f*u,cx,cy+0.8f*u);
      using(var dot=new SolidBrush(glyph))g.FillEllipse(dot,cx-1.05f*u,cy+2.4f*u,2.1f*u,2.1f*u);
     }else if(badge==LogoBadge.Error){
      g.DrawLine(gp,cx-2.6f*u,cy-2.6f*u,cx+2.6f*u,cy+2.6f*u);
      g.DrawLine(gp,cx+2.6f*u,cy-2.6f*u,cx-2.6f*u,cy+2.6f*u);
     }else{
      g.DrawLine(gp,cx-2.8f*u,cy,cx+2.8f*u,cy);
     }
    }
    g.SmoothingMode=sm;
   }
  }
 }

 internal static class ServiceArtwork {
  internal static readonly Bitmap Antigravity=Load("Antigravity"),AntigravityIde=Load("AntigravityIDE"),Gemini=Load("Gemini");
  static Bitmap Load(string name){using(var stream=typeof(ServiceArtwork).Assembly.GetManifestResourceStream("Service."+name+".png"))using(var image=Image.FromStream(stream))return new Bitmap(image);}
 }
}
