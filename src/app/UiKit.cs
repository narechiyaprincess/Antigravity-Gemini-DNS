using System;
using System.Collections.Concurrent;
using System.Collections.Generic;
using System.Diagnostics;
using System.Drawing;
using System.Drawing.Drawing2D;
using System.Drawing.Text;
using System.IO;
using System.Linq;
using System.Runtime.InteropServices;
using System.Windows.Forms;

namespace AGDNS {

 // Loads embedded AGDNS Sans static TrueType faces directly from assembly resources into both Win32 GDI
 // (AddFontMemResourceEx, used by TextRenderer/Label/TextBox/RichTextBox with hardware ClearType) and GDI+
 // (PrivateFontCollection, used by System.Drawing.Font). Never writes temp files; falls back to Segoe UI on failure.
 internal static class EmbeddedFonts {
  public const string RegularFamilyName="AGDNS Sans";
  public const string MediumFamilyName="AGDNS Sans Medium";
  public const string SemiBoldFamilyName="AGDNS Sans SemiBold";

  [DllImport("gdi32.dll")]static extern IntPtr AddFontMemResourceEx(IntPtr pbFont,uint cbFont,IntPtr pdv,[In] ref uint pcFonts);

  static readonly PrivateFontCollection collection=new PrivateFontCollection();
  static readonly List<IntPtr> gdiHandles=new List<IntPtr>();
  static readonly List<IntPtr> pinnedBuffers=new List<IntPtr>();
  static readonly Dictionary<string,FontFamily> byName=new Dictionary<string,FontFamily>(StringComparer.OrdinalIgnoreCase);

  public static bool Loaded{get;private set;}

  static EmbeddedFonts(){
   string[] resources={
    "Font.AGDNSSans-Regular.ttf",
    "Font.AGDNSSans-Medium.ttf",
    "Font.AGDNSSans-SemiBold.ttf",
    "Font.AGDNSSans-Italic.ttf"
   };
   try{
    var asm=typeof(EmbeddedFonts).Assembly;
    foreach(string res in resources){
     using var stream=asm.GetManifestResourceStream(res);
     if(stream==null)continue;
     var bytes=new byte[stream.Length];
     int read=0;
     while(read<bytes.Length){
      int n=stream.Read(bytes,read,bytes.Length-read);
      if(n<=0)break;
      read+=n;
     }
     if(read<=0)continue;
     IntPtr ptr=Marshal.AllocCoTaskMem(read);
     Marshal.Copy(bytes,0,ptr,read);
     pinnedBuffers.Add(ptr);
     uint pcFonts=0;
     IntPtr h=AddFontMemResourceEx(ptr,(uint)read,IntPtr.Zero,ref pcFonts);
     if(h!=IntPtr.Zero)gdiHandles.Add(h);
     collection.AddMemoryFont(ptr,read);
    }
    foreach(var ff in collection.Families){
     byName[ff.Name]=ff;
    }
    Loaded=byName.ContainsKey(RegularFamilyName)&&byName.ContainsKey(MediumFamilyName)&&byName.ContainsKey(SemiBoldFamilyName);
   }catch{
    Loaded=false;
   }
  }

  public static bool Has(string family)=>!string.IsNullOrEmpty(family)&&byName.ContainsKey(family);
  public static bool TryGetFamily(string family,out FontFamily ff){
   if(!string.IsNullOrEmpty(family)&&byName.TryGetValue(family,out ff))return true;
   ff=null;return false;
  }
 }

 // A paint that fails does not stop the program: the control stays as it was and the failure is written down (a short file next to the settings), so the cause can be read later.
 internal static class UiDiag {
  public static bool Enabled;   // on in the real window only; the self-test and the render run write nothing
  static int written;
  static string FilePath=>Path.Combine(AppPaths.SafeLocalAppData(),AppIdentity.StorageName,"ui-errors.log");
  public static void Thread(Exception e){Write("window",e);}
  public static void Paint(string who,Exception e)=>Write("paint of "+who,e);
  static void Write(string who,Exception e){
   if(!Enabled||written>=20)return;
   try{
    written++;Directory.CreateDirectory(Path.GetDirectoryName(FilePath));
    var fi=new FileInfo(FilePath);if(fi.Exists&&fi.Length>64*1024)return;
    File.AppendAllText(FilePath,DateTime.Now.ToString("yyyy-MM-dd HH:mm:ss")+"  "+who+" failed: "+e.ToString()+Environment.NewLine+Environment.NewLine);
   }catch{}
  }
 }

 internal static class Theme {
  public const int ContentInset=14,SectionGap=10,FieldHeight=36,SurfaceRadius=12;
  public const int RadiusSm=6,RadiusMd=8,RadiusCtrl=10;
  public const float PageTitlePt=11.5f,ActionPt=10f,RowTitlePt=9.5f,BodyPt=9f,LinkTitlePt=8.75f,SupportPt=8.5f,SecondaryPt=8.25f,MetaPt=8f,RowSubPt=7.5f,MicroPt=7.5f,BadgePt=7f;
  public const int HoverMs=120,PressMs=80,ColorMs=160,StatusMs=180;
  public const int TooltipInitialDelayMs=850,TooltipReshowDelayMs=450;
  public static ToolTip CreateToolTip(int autoPopMs=8000)=>new ToolTip{InitialDelay=TooltipInitialDelayMs,ReshowDelay=TooltipReshowDelayMs,AutoPopDelay=autoPopMs};

  // Midnight-obsidian dark utility palette
  public static readonly Color
   Bg=Color.FromArgb(12,16,23),
   Field=Color.FromArgb(17,22,32),
   Card=Color.FromArgb(20,26,38),
   CardTop=Color.FromArgb(24,32,47),
   Raised=Color.FromArgb(28,36,51),
   Soft=Raised,
   NeutralHover=Color.FromArgb(37,47,66),
   NeutralPressed=Color.FromArgb(23,29,42),
   Disabled=Color.FromArgb(24,29,40),
   Divider=Color.FromArgb(33,42,59),
   Line=Color.FromArgb(44,56,78),
   BorderStrong=Color.FromArgb(66,82,112),
   ControlBorder=Color.FromArgb(92,110,142),
   NavSel=Color.FromArgb(24,38,66),
   Text=Color.FromArgb(238,242,248),
   TextSub=Color.FromArgb(182,193,212),
   Muted=Color.FromArgb(148,160,182),
   MutedDim=Color.FromArgb(130,142,165),
   HeaderBrand=Color.FromArgb(164,174,192),
   HeaderVersion=Color.FromArgb(118,129,150),
   Accent=Color.FromArgb(44,98,224),
   AccentHover=Color.FromArgb(66,120,242),
   // Fill-side hover tone: measured so white ActionOn text keeps >=4.5:1 even at the gradient top (Mix +8% white).
   // AccentHover stays the ink-on-dark tone; the two roles must not share one token.
   AccentHoverFill=Color.FromArgb(56,102,206),
   AccentPressed=Color.FromArgb(35,80,190),
   StatusInfo=Color.FromArgb(132,174,250),
   Focus=Color.FromArgb(154,190,255),
   Orange=Color.FromArgb(255,138,61),
   Green=Color.FromArgb(52,218,158),
   GreenSolid=Color.FromArgb(19,118,84),
   GreenPressed=Color.FromArgb(17,108,77),
   Amber=Color.FromArgb(240,192,82),
   AmberSolid=Color.FromArgb(172,128,32),
   AmberPressed=Color.FromArgb(164,122,34),
   Red=Color.FromArgb(232,106,114),
   Danger=Color.FromArgb(172,48,60),
   DangerHover=Color.FromArgb(192,58,70),
   DangerPressed=Color.FromArgb(144,38,49),
   ActionOn=Color.White,
   StatusGoodBg=Color.FromArgb(16,40,36),
   StatusWarnBg=Color.FromArgb(42,35,22),
   StatusErrorBg=Color.FromArgb(46,24,30),
   StatusInfoBg=Color.FromArgb(20,34,60),
   TrackOff=Color.FromArgb(42,52,70),
   TrackDisabled=Color.FromArgb(26,32,44),
   KnobDisabled=Color.FromArgb(100,112,132),
   IconTileBg=Field,
   IconInk=Color.FromArgb(156,178,220),
   SegmentRim=Color.FromArgb(64,112,226),
   RowHover=Color.FromArgb(25,33,48),
   LogText=Color.FromArgb(212,219,232);

  public static float ScaleOf(Control control)=>((control?.FindForm()?.DeviceDpi??control?.DeviceDpi)??96)/96f;

  public static bool HighContrast=>SystemInformation.HighContrast;
  public static void FocusRing(Graphics g,Control control,float radius=RadiusCtrl){
   if(control==null||!control.Focused)return;
   float k=ScaleOf(control);
   Color ring=HighContrast?SystemColors.Highlight:Focus;
   Color gap=HighContrast?SystemColors.Window:Bg;
   using(var pg=Round(new RectangleF(2.5f*k,2.5f*k,Math.Max(1,control.Width-5*k-1),Math.Max(1,control.Height-5*k-1)),Math.Max(1,radius-1)*k))
   using(var penGap=new Pen(gap,1.25f*k))g.DrawPath(penGap,pg);
   using(var p=Round(new RectangleF(1f*k,1f*k,Math.Max(1,control.Width-2*k-1),Math.Max(1,control.Height-2*k-1)),radius*k))
   using(var pen=new Pen(ring,2f*k))g.DrawPath(pen,p);
  }
  public static void FillGradientCard(Graphics g,GraphicsPath path,RectangleF bounds,Color top,Color bottom){
   if(bounds.Width<=0||bounds.Height<=0){using(var b=new SolidBrush(bottom))g.FillPath(b,path);return;}
   using(var b=new LinearGradientBrush(bounds,top,bottom,LinearGradientMode.Vertical))g.FillPath(b,path);
  }
  public static void DrawAuroraBackdrop(Graphics g,RectangleF bounds,Color glowColor,float intensity=0.14f,float centerXRatio=0.5f,float centerYRatio=0f){
   if(bounds.Width<=2||bounds.Height<=2||intensity<=0f)return;
   int alpha=Math.Clamp((int)Math.Round(255f*intensity),0,255);
   if(alpha==0)return;
   float rx=bounds.Width*0.72f,ry=bounds.Height*0.85f;
   float cx=bounds.X+bounds.Width*centerXRatio,cy=bounds.Y+bounds.Height*centerYRatio;
   var ellipse=new RectangleF(cx-rx,cy-ry,rx*2f,ry*2f);
   using(var gp=new GraphicsPath()){
    gp.AddEllipse(ellipse);
    using(var pgb=new PathGradientBrush(gp)){
     pgb.CenterPoint=new PointF(cx,cy);
     pgb.CenterColor=Color.FromArgb(alpha,glowColor);
     pgb.SurroundColors=new[]{Color.FromArgb(0,glowColor)};
     var savedClip=g.Save();g.SetClip(bounds,CombineMode.Intersect);
     g.FillPath(pgb,gp);
     g.Restore(savedClip);
    }
   }
  }
  public static GraphicsPath Round(RectangleF r,float rad){
   var p=new GraphicsPath();float d=Math.Min(rad*2,Math.Min(r.Width,r.Height));
   if(d<=0){p.AddRectangle(r);return p;}
   p.AddArc(r.X,r.Y,d,d,180,90);p.AddArc(r.Right-d,r.Y,d,d,270,90);p.AddArc(r.Right-d,r.Bottom-d,d,d,0,90);p.AddArc(r.X,r.Bottom-d,d,d,90,90);p.CloseFigure();return p;
  }
  public static Color Mix(Color a,Color b,float t){
   t=Math.Clamp(t,0f,1f);
   return Color.FromArgb((int)(a.R+(b.R-a.R)*t),(int)(a.G+(b.G-a.G)*t),(int)(a.B+(b.B-a.B)*t));
  }
  static readonly HashSet<string> installed=LoadFamilies();
  static HashSet<string> LoadFamilies(){try{using(var c=new System.Drawing.Text.InstalledFontCollection())return new HashSet<string>(c.Families.Select(f=>f.Name),StringComparer.OrdinalIgnoreCase);}catch{return new HashSet<string>();}}
  public static bool Has(string family)=>EmbeddedFonts.Has(family)||installed.Contains(family);
  // Embedded AGDNS Sans typography (based on SIL OFL 1.1 Google Sans):
  // Regular (400, opsz 17) for body/support copy, Medium (500, opsz 17.3) for controls/buttons/metrics,
  // SemiBold (600, opsz 18) for hero headlines and page titles; falls back cleanly to Segoe UI if absent.
  public static string Family(float pt,bool bold){
   if(EmbeddedFonts.Loaded){
    if(!bold)return EmbeddedFonts.RegularFamilyName;
    return pt>=11.25f?EmbeddedFonts.SemiBoldFamilyName:EmbeddedFonts.MediumFamilyName;
   }
   return bold?"Segoe UI Semibold":"Segoe UI";
  }
  public static bool IsBoldWeight(Font f)=>f!=null&&(f.Bold||f.FontFamily.Name.EndsWith("Medium",StringComparison.OrdinalIgnoreCase)||f.FontFamily.Name.EndsWith("SemiBold",StringComparison.OrdinalIgnoreCase));
  public static Font CreateFont(string family,float size,FontStyle style=FontStyle.Regular,GraphicsUnit unit=GraphicsUnit.Point){
   if(EmbeddedFonts.TryGetFamily(family,out var ff)){
    FontStyle eff=style;
    if(!ff.IsStyleAvailable(eff))eff=FontStyle.Regular;
    return new Font(ff,size,eff,unit);
   }
   return new Font(family,size,style,unit);
  }
  public static float LogicalPoints(Font font,float scale)=>font.Unit==GraphicsUnit.Pixel?font.Size*72f/(96f*scale):font.SizeInPoints;
  public static Font CreatePixelFont(Font source,float px){
   if(source==null)return CreateFont(Family(9f,false),px,FontStyle.Regular,GraphicsUnit.Pixel);
   return new Font(source.FontFamily,px,source.Style,GraphicsUnit.Pixel);
  }
  public static Font F(float pt,bool bold=false)=>CreateFont(Family(pt,bold),pt);
  public static Font FItalic(float pt)=>CreateFont(Family(pt,false),pt,FontStyle.Italic);
  // Owner-drawn text uses the same target DPI as its geometry, independent of the paint HDC.
  public static Font PaintFont(float pt,float scale,bool bold=false)=>CreateFont(Family(pt,bold),pt*scale*96f/72f,FontStyle.Regular,GraphicsUnit.Pixel);
  public static Font PaintItalicFont(float pt,float scale)=>CreateFont(Family(pt,false),pt*scale*96f/72f,FontStyle.Italic,GraphicsUnit.Pixel);
  public static Font PaintMonoFont(float pt,float scale)=>new Font(MonoFont,pt*scale*96f/72f,GraphicsUnit.Pixel);
  static readonly ConcurrentDictionary<(string family,float px,FontStyle style),Font> fontCache=new ConcurrentDictionary<(string,float,FontStyle),Font>();
  // Thread-safe cached fonts for paint paths; callers must not dispose the returned Font.
  public static Font CachedPaintFont(float pt,float scale,bool bold=false){
   string fam=Family(pt,bold);
   float px=(float)Math.Round(pt*scale*96f/72f,2);
   return fontCache.GetOrAdd((fam,px,FontStyle.Regular),k=>CreateFont(k.family,k.px,k.style,GraphicsUnit.Pixel));
  }
  public static Font CachedMonoFont(float pt,float scale){
   float px=(float)Math.Round(pt*scale*96f/72f,2);
   return fontCache.GetOrAdd((MonoFont,px,FontStyle.Regular),k=>new Font(k.family,k.px,k.style,GraphicsUnit.Pixel));
  }
  internal static bool IsCachedFont(Font font){
   if(font==null)return false;
   foreach(var f in fontCache.Values)if(ReferenceEquals(f,font))return true;
   return false;
  }
  // Unified typography tokens: restrained native hierarchy without oversized headers.
  public static Font FontStatus()=>F(14.5f,true);
  public static Font FontPageTitle()=>F(11.5f,true);
  public static Font FontSection()=>F(8f,true);
  public static Font FontBody(bool bold=false)=>F(9f,bold);
  public static Font FontSupport(bool bold=false)=>F(8.5f,bold);
  public static Font FontSecondary(bool bold=false)=>F(8.25f,bold);
  public static Font FontMeta(bool bold=false)=>F(8f,bold);
  public static Font FontMono(float pt=8.5f)=>new Font(MonoFont,pt);
  [StructLayout(LayoutKind.Sequential)]struct ParaFormat2{
   public int cbSize;public uint dwMask;public short wNumbering,wEffects;
   public int dxStartIndent,dxRightIndent,dxOffset;public short wAlignment,cTabCount;
   [MarshalAs(UnmanagedType.ByValArray,SizeConst=32)]public int[] rgxTabs;
   public int dySpaceBefore,dySpaceAfter,dyLineSpacing;public short sStyle;
   public byte bLineSpacingRule,bOutlineLevel;public short wShadingWeight,wShadingStyle,wNumberingStart,wNumberingStyle,wNumberingTab,wBorderSpace,wBorderWidth,wBorders;
  }
  [DllImport("user32.dll",CharSet=CharSet.Auto)]static extern IntPtr SendMessage(IntPtr hWnd,int msg,IntPtr wParam,ref ParaFormat2 lParam);
  // Comfortable line-height (1.28x) and subtle paragraph spacing for compact log/console/details RichTextBox surfaces.
  public static void StyleConsole(RichTextBox box,int lineSpacingRule5=25,int spaceAfterTwips=55){
   if(box==null||box.IsDisposed||!box.IsHandleCreated)return;
   StyleConsoleRange(box,0,box.TextLength,lineSpacingRule5,spaceAfterTwips);
  }
  public static void StyleConsoleRange(RichTextBox box,int start,int length,int lineSpacingRule5=25,int spaceAfterTwips=55){
   if(box==null||box.IsDisposed||!box.IsHandleCreated)return;
   try{
    int selStart=box.SelectionStart,selLen=box.SelectionLength;
    int s=Math.Clamp(start,0,box.TextLength);
    int len=Math.Clamp(length,0,Math.Max(0,box.TextLength-s));
    box.SelectionStart=s;box.SelectionLength=len;
    var pf=new ParaFormat2{cbSize=Marshal.SizeOf<ParaFormat2>(),dwMask=0x00000100|0x00000080,bLineSpacingRule=5,dyLineSpacing=lineSpacingRule5,dySpaceAfter=spaceAfterTwips,rgxTabs=new int[32]};
    SendMessage(box.Handle,0x0447,(IntPtr)1,ref pf);   // EM_SETPARAFORMAT, SCF_SELECTION
    box.SelectionStart=selStart;box.SelectionLength=selLen;
   }catch{}
  }
  // The largest size (down to minPt) at which the text fits the width; the caller disposes the font. A text that cannot fit even then keeps the smallest size and is ellipsised by its painter.
  public static Font Fit(Graphics g,string text,float pt,float minPt,int width,bool bold=false,float? scale=null)
   => Fit(g,text,pt,minPt,width,out _,bold,scale);
  public static Font Fit(Graphics g,string text,float pt,float minPt,int width,out float fittedPt,bool bold=false,float? scale=null){
   Font Make(float size)=>scale.HasValue?PaintFont(size,scale.Value,bold):F(size,bold);
   for(float size=pt;size>=minPt;size-=.25f){
    var font=Make(size);
    if(string.IsNullOrEmpty(text)||TextRenderer.MeasureText(g,text,font,Size.Empty,TextFormatFlags.NoPadding|TextFormatFlags.SingleLine).Width<=width){
     fittedPt=size;return font;
    }
    font.Dispose();
   }
   fittedPt=minPt;return Make(minPt);
  }
  public static void StyleContextMenu(ContextMenuStrip menu){
   if(menu==null)return;
   menu.Renderer=new DarkMenuRenderer();
   menu.ShowImageMargin=false;
   menu.BackColor=Card;
   menu.ForeColor=Text;
   menu.Font=FontBody();
  }
  public static void AttachDarkEditMenu(TextBoxBase box,bool readOnly=true){
   if(box==null||box.IsDisposed)return;
   var prev=box.ContextMenuStrip;
   if(prev!=null){
    box.ContextMenuStrip=null;
    var pf=prev.Font;prev.Dispose();pf?.Dispose();
   }
   var menu=new ContextMenuStrip();
   StyleContextMenu(menu);
   var menuFont=menu.Font;
   if(!readOnly){
    var cut=new ToolStripMenuItem(L.En?"Cut":"Вырезать",null,(_,__)=>box.Cut());
    menu.Items.Add(cut);
   }
   var copy=new ToolStripMenuItem(L.En?"Copy":"Копировать",null,(_,__)=>box.Copy());
   menu.Items.Add(copy);
   if(!readOnly){
    var paste=new ToolStripMenuItem(L.En?"Paste":"Вставить",null,(_,__)=>box.Paste());
    var del=new ToolStripMenuItem(L.En?"Delete":"Удалить",null,(_,__)=>{if(box.SelectionLength>0)box.SelectedText="";});
    menu.Items.Add(paste);menu.Items.Add(del);
   }
   menu.Items.Add(new ToolStripSeparator());
   var selectAll=new ToolStripMenuItem(L.En?"Select all":"Выбрать всё",null,(_,__)=>box.SelectAll());
   menu.Items.Add(selectAll);
   menu.Opening+=(_,__)=>{
    if(box.IsDisposed)return;
    bool hasSel=box.SelectionLength>0;
    copy.Enabled=hasSel;
    selectAll.Enabled=box.TextLength>0;
    if(!readOnly){
     if(menu.Items[0] is ToolStripMenuItem cutItem)cutItem.Enabled=hasSel;
     if(menu.Items.Count>3&&menu.Items[2] is ToolStripMenuItem pasteItem){bool canPaste=false;try{canPaste=Clipboard.ContainsText();}catch(System.Runtime.InteropServices.ExternalException){}pasteItem.Enabled=canPaste;}
     if(menu.Items.Count>4&&menu.Items[3] is ToolStripMenuItem delItem)delItem.Enabled=hasSel;
    }
   };
   box.ContextMenuStrip=menu;
   void OnBoxDisposed(object s,EventArgs e){
    box.Disposed-=OnBoxDisposed;
    if(ReferenceEquals(box.ContextMenuStrip,menu))box.ContextMenuStrip=null;
    if(!menu.IsDisposed)menu.Dispose();
    menuFont?.Dispose();
   }
   box.Disposed+=OnBoxDisposed;
  }
  public static readonly string IconFont=Has("Segoe Fluent Icons")?"Segoe Fluent Icons":"Segoe MDL2 Assets";
  public static readonly string MonoFont=Has("Cascadia Mono")?"Cascadia Mono":"Consolas";
 }

 // One scale for good / so-so / bad for every measured figure: the benchmark table and the profile card colour their numbers by these limits.
 internal static class Latency {
  public const long GoodBelowMs=300,SlowFromMs=800;   // DoH median, peak and spread: green below 300 ms, amber up to 800 ms, red from there (a median above 700 ms is also the «Медленно» verdict)
  public const double AvailabilityGood=0.9,AvailabilityOk=0.6;
  public static Color Of(long ms)=>ms<0?Theme.Muted:ms<GoodBelowMs?Theme.Green:ms<SlowFromMs?Theme.Amber:Theme.Red;
  public static Color OfTls(long ms)=>ms<0?Theme.Muted:Of(ms/2);   // a TLS handshake takes about two round trips: its limits are twice as wide
  public static Color OfAvailability(double a)=>a>=AvailabilityGood?Theme.Green:a>=AvailabilityOk?Theme.Amber:Theme.Red;
 }

 // One UI-thread clock for every small transition (hover, toggle, navigation, logo). It runs only while something moves.
 // Off in smoke/self-test renders (instant states) and when Windows "Show animations" is off.
 internal static class Motion {
  public static bool Enabled=true;
  public static bool Interactive=true;
  public static bool UserEnabled=true;
  public static event Action<bool> Changed;
  [DllImport("user32.dll")]static extern bool SystemParametersInfo(uint uiAction,uint uiParam,out bool pvParam,uint fWinIni);
  public static bool IsReducedMotion(){
   try{
    if(!SystemInformation.UIEffectsEnabled)return true;
    if(SystemParametersInfo(0x1042,0,out bool animOn,0)&&!animOn)return true;
   }catch{}
   return false;
  }
  public static void Configure(bool interactive,bool userEnabled){
   Interactive=interactive;UserEnabled=userEnabled;
   bool next=interactive&&userEnabled&&!IsReducedMotion();
   bool prev=Enabled;Enabled=next;
   if(!next){
    if(timer!=null&&timer.Enabled)timer.Stop();
    if(steps.Count>0){
     var pending=steps.ToArray();
     steps.Clear();
     foreach(var step in pending){try{step();}catch{}}
    }
   }
   if(prev!=next)Changed?.Invoke(next);
  }
  public static void SetUserEnabled(bool enabled)=>Configure(Interactive,enabled);
  static System.Windows.Forms.Timer timer;
  static readonly List<Func<bool>> steps=new List<Func<bool>>();
  public static void Run(Func<bool> step){
   if(!Enabled)return;
   if(timer==null){timer=new System.Windows.Forms.Timer{Interval=15};timer.Tick+=(_,__)=>{for(int i=steps.Count-1;i>=0;i--){bool more;try{more=steps[i]();}catch{more=false;}if(!more)steps.RemoveAt(i);}if(steps.Count==0)timer.Stop();};}
   if(!steps.Contains(step))steps.Add(step);
   if(!timer.Enabled)timer.Start();
  }
  public static float Ease(float t)=>1f-(1f-t)*(1f-t)*(1f-t);   // ease-out cubic
  public static float EaseOutQuint(float t){float u=1f-Math.Clamp(t,0f,1f);return 1f-u*u*u*u*u;}
 }
 internal sealed class Anim {
  readonly Control owner;readonly int ms;float from,to,val;long start;bool running;
  public Anim(Control owner,float initial,int ms){this.owner=owner;val=from=to=initial;this.ms=ms;}
  public float Value=>val;
  public float Target=>to;
  public void To(float target,bool instant=false){
   if(instant||!Motion.Enabled||!owner.IsHandleCreated||!owner.Visible){running=false;val=from=to=target;owner.Invalidate();return;}
   if(target==to)return;
   from=val;to=target;start=Stopwatch.GetTimestamp();
   if(!running){running=true;Motion.Run(Step);}
  }
  bool Step(){
   if(owner.IsDisposed){running=false;return false;}
   if(!Motion.Enabled||!owner.Visible){val=to;running=false;if(Motion.Enabled)owner.Invalidate();return false;}
   float t=(float)((Stopwatch.GetTimestamp()-start)*1000.0/Stopwatch.Frequency/ms);
   if(t>=1f){val=to;running=false;owner.Invalidate();return false;}
   val=from+(to-from)*Motion.Ease(t);owner.Invalidate();return true;
  }
 }
 internal sealed class ColorAnim {
  readonly Anim anim;Color from,to;
  public ColorAnim(Control owner,Color initial,int ms){from=to=initial;anim=new Anim(owner,1f,ms);}
  public Color Value=>Theme.Mix(from,to,anim.Value);
  public Color Target=>to;
  public void To(Color target,bool instant=false){
   if(target==to&&!instant)return;
   from=Value;to=target;anim.To(0f,true);anim.To(1f,instant);
  }
 }

 // Shared breathing pulse for controls with a busy state (Segmented, ServicePicker).
 internal sealed class BusyPulse {
  readonly Control owner;
  bool active;
  public BusyPulse(Control owner){this.owner=owner;}
  public bool Active{
   get=>active;
   set{
    if(active==value)return;
    active=value;
    owner.Cursor=value?Cursors.AppStarting:Cursors.Hand;
    if(value&&Motion.Enabled)Motion.Run(Step);
    owner.Invalidate();
   }
  }
  public void OnVisibleChanged(){if(owner.Visible&&active&&Motion.Enabled)Motion.Run(Step);}
  public float Phase=>!active?0f:!Motion.Enabled?1f:.5f+.5f*(float)Math.Sin(Stopwatch.GetTimestamp()*Math.PI*2/Stopwatch.Frequency/1.2);
  bool Step(){
   if(owner.IsDisposed||!active||!Motion.Enabled||!owner.Visible||owner.FindForm()?.WindowState==FormWindowState.Minimized){owner.Invalidate();return false;}
   owner.Invalidate();return true;
  }
 }

 // Shared numeric + unit splitting and baseline-aligned rendering for ProfileTelemetry and BenchTable.
 internal static class ValueUnitLayout {
  public const TextFormatFlags Single=TextFormatFlags.SingleLine|TextFormatFlags.NoPadding;

  public static (string Num,string Unit) Split(string value){
   value=value??"";
   int sp=value.IndexOf(' ');
   return sp>0&&char.IsDigit(value[0])?(value.Substring(0,sp),value.Substring(sp+1)):(value,"");
  }

  public static int MeasureWidth(Graphics g,string text,Font font)=>
   string.IsNullOrEmpty(text)?0:TextRenderer.MeasureText(g,text,font,Size.Empty,Single).Width;

  // Draws left-aligned numeric figure + baseline-aligned unit; returns the X coordinate right after the unit.
  public static float DrawLeft(Graphics g,string num,string unit,Font numFont,Font unitFont,float x,float topY,int numHeight,Color numInk,Color unitInk,float k,int maxWidth){
   int nw=MeasureWidth(g,num,numFont);
   TextRenderer.DrawText(g,num,numFont,new Rectangle((int)x,(int)topY,nw+2,numHeight),numInk,Single);
   float end=x+nw+2*k;
   if(!string.IsNullOrEmpty(unit)&&unitFont!=null){
    int uh=TextRenderer.MeasureText(g,"0",unitFont,Size.Empty,Single).Height;
    int uw=MeasureWidth(g,unit,unitFont);
    int room=Math.Max(1,maxWidth-nw-(int)(2*k));
    // Align typographic baselines using the font's ascent/em ratio (~0.78 for AGDNS Sans / Segoe UI).
    int uy=(int)Math.Round(topY+0.78f*(numHeight-uh));
    TextRenderer.DrawText(g,unit,unitFont,new Rectangle((int)end,uy,room,uh),unitInk,Single);
    end+=uw;
   }
   return end;
  }

  // Draws right-aligned numeric figure + baseline-aligned unit (with optional tinted pill chip) inside cell.
  public static void DrawRight(Graphics g,string text,Font numFont,Font unitFont,RectangleF cell,Color ink,Color unitInk,Color chipBg,float chipMix,float k,float padRight=8f,bool preserveClip=false){
   TextFormatFlags clip=preserveClip?TextFormatFlags.PreserveGraphicsClipping:TextFormatFlags.Default;
   TextFormatFlags f=TextFormatFlags.VerticalCenter|Single|clip;
   var (num,unit)=Split(text);
   int right=(int)(cell.Right-padRight*k);
   int uw=unit.Length>0?MeasureWidth(g,unit,unitFont):0;
   int nw=MeasureWidth(g,num,numFont);
   int nx=Math.Max((int)cell.X,right-uw-(unit.Length>0?(int)(2*k):0)-nw);
   if(chipMix>0f){
    float ch=Math.Min(cell.Height-6*k,22*k),cx=Math.Max(cell.X+1*k,nx-6*k),cw=right+6*k-cx;
    var r=new RectangleF(cx,cell.Y+(cell.Height-ch)/2f,cw,ch);
    var old=g.SmoothingMode;g.SmoothingMode=SmoothingMode.AntiAlias;
    using(var p=Theme.Round(r,ch/2f))using(var b=new SolidBrush(Theme.Mix(chipBg,ink,chipMix)))g.FillPath(b,p);
    g.SmoothingMode=old;
   }
   TextRenderer.DrawText(g,num,numFont,new Rectangle(nx,(int)cell.Y,nw+1,(int)cell.Height),ink,f);
   if(unit.Length>0){
    int fh=TextRenderer.MeasureText(g,num,numFont,Size.Empty,Single).Height;
    int uh=TextRenderer.MeasureText(g,unit,unitFont,Size.Empty,Single).Height;
    // Align unit baseline cleanly with vertically centred numeric figure (ascent ratio ~0.78).
    int uy=(int)Math.Round(cell.Y+(cell.Height-uh)/2f+0.28f*(fh-uh));
    TextFormatFlags uf=TextFormatFlags.Top|Single|(preserveClip?TextFormatFlags.PreserveGraphicsClipping:TextFormatFlags.NoClipping);
    TextRenderer.DrawText(g,unit,unitFont,new Rectangle(right-uw,uy,uw+2,uh+1),unitInk,uf);
   }
  }
 }

 internal sealed class DarkColors:ProfessionalColorTable{
  public override Color ToolStripDropDownBackground=>Theme.Card;
  public override Color ImageMarginGradientBegin=>Theme.Card;
  public override Color ImageMarginGradientMiddle=>Theme.Card;
  public override Color ImageMarginGradientEnd=>Theme.Card;
  public override Color MenuBorder=>Theme.Line;
  public override Color MenuItemBorder=>Theme.NavSel;
  public override Color MenuItemSelected=>Theme.Soft;
  public override Color MenuItemSelectedGradientBegin=>Theme.Soft;
  public override Color MenuItemSelectedGradientEnd=>Theme.Soft;
  public override Color SeparatorDark=>Theme.Line;
  public override Color SeparatorLight=>Theme.Line;
 }

 internal sealed class DarkMenuRenderer:ToolStripProfessionalRenderer{
  public DarkMenuRenderer():base(new DarkColors()){RoundedEdges=false;}
  protected override void OnRenderToolStripBorder(ToolStripRenderEventArgs e){
   float k=Theme.ScaleOf(e.ToolStrip),w=Math.Max(1f,k),half=w/2f;
   using(var pen=new Pen(Theme.Line,w))e.Graphics.DrawRectangle(pen,half,half,Math.Max(1f,e.ToolStrip.Width-w),Math.Max(1f,e.ToolStrip.Height-w));
  }
  protected override void OnRenderMenuItemBackground(ToolStripItemRenderEventArgs e){
   float k=Theme.ScaleOf(e.ToolStrip);
   int mx=(int)Math.Round(3*k),my=(int)Math.Round(1*k);
   var r=new Rectangle(mx,my,Math.Max(1,e.Item.Width-2*mx),Math.Max(1,e.Item.Height-2*my));
   if(e.Item.Selected&&e.Item.Enabled){
    var g=e.Graphics;g.SmoothingMode=SmoothingMode.AntiAlias;
    using(var p=Theme.Round(r,Theme.RadiusSm*k))using(var b=new SolidBrush(Theme.NavSel))g.FillPath(b,p);
   }else{
    using(var b=new SolidBrush(Theme.Card))e.Graphics.FillRectangle(b,0,0,e.Item.Width,e.Item.Height);
   }
  }
  protected override void OnRenderItemText(ToolStripItemTextRenderEventArgs e){
   e.TextColor=e.Item.Enabled?Theme.Text:Theme.MutedDim;
   base.OnRenderItemText(e);
  }
  protected override void OnRenderSeparator(ToolStripSeparatorRenderEventArgs e){
   float k=Theme.ScaleOf(e.ToolStrip);
   int y=e.Item.Height/2,pad=(int)Math.Round(8*k);
   using(var pen=new Pen(Theme.Divider,Math.Max(1f,k)))e.Graphics.DrawLine(pen,pad,y,Math.Max(pad,e.Item.Width-pad),y);
  }
 }

 internal class Surface:Control{
  protected Surface(){SetStyle(ControlStyles.AllPaintingInWmPaint|ControlStyles.OptimizedDoubleBuffer|ControlStyles.ResizeRedraw|ControlStyles.UserPaint|ControlStyles.SupportsTransparentBackColor|ControlStyles.Selectable,true);BackColor=Color.Transparent;}
  protected override void OnGotFocus(EventArgs e){Invalidate();base.OnGotFocus(e);}
  protected override void OnLostFocus(EventArgs e){Invalidate();base.OnLostFocus(e);}
  protected override void OnMouseDown(MouseEventArgs e){if(CanSelect)Focus();base.OnMouseDown(e);}
  protected float K=>Theme.ScaleOf(this);
 }

 internal class RoundPanel:Panel{
  public Color Fill=Theme.Card;public float Radius=Theme.SurfaceRadius;public Color Border=Theme.Line;
  public Color GradientTop=Color.Empty;public Color TopSheen=Color.Empty;
  public bool RoundTop=true,RoundBottom=true;
  public bool DrawTopBorder=true,DrawBottomBorder=true;
  public RoundPanel(){SetStyle(ControlStyles.AllPaintingInWmPaint|ControlStyles.OptimizedDoubleBuffer|ControlStyles.ResizeRedraw|ControlStyles.UserPaint|ControlStyles.SupportsTransparentBackColor,true);BackColor=Color.Transparent;}
  static GraphicsPath BuildPath(RectangleF b,float r,bool top,bool bot){
   if(top&&bot)return Theme.Round(b,r);
   var p=new GraphicsPath();
   float d=Math.Max(0.1f,Math.Min(r*2f,Math.Min(b.Width,b.Height)));
   if(r<=0.2f||(!top&&!bot)){p.AddRectangle(b);return p;}
   if(top){p.AddArc(b.X,b.Y,d,d,180,90);p.AddArc(b.Right-d,b.Y,d,d,270,90);}
   else{p.AddLine(b.X,b.Y,b.Right,b.Y);}
   if(bot){p.AddArc(b.Right-d,b.Bottom-d,d,d,0,90);p.AddArc(b.X,b.Bottom-d,d,d,90,90);}
   else{p.AddLine(b.Right,b.Bottom,b.X,b.Bottom);}
   p.CloseFigure();
   return p;
  }
  protected override void OnPaint(PaintEventArgs e){
   var g=e.Graphics;g.SmoothingMode=SmoothingMode.AntiAlias;
   float k=Theme.ScaleOf(this);
   var bounds=new RectangleF(0,0,Math.Max(1,Width-1),Math.Max(1,Height-1));
   using(var p=BuildPath(bounds,Radius*k,RoundTop,RoundBottom)){
    if(GradientTop!=Color.Empty)Theme.FillGradientCard(g,p,bounds,GradientTop,Fill);
    else using(var b=new SolidBrush(Fill))g.FillPath(b,p);
    if(TopSheen!=Color.Empty&&Width>6){
     var saved=g.Save();g.SetClip(p,CombineMode.Intersect);
     using(var pen=new Pen(TopSheen,1f))g.DrawLine(pen,1f,1f,Width-2f,1f);
     g.Restore(saved);
    }
    if(Border.A>0){
     using var pen=new Pen(Border);
     if(DrawTopBorder&&DrawBottomBorder){g.DrawPath(pen,p);}
     else{
      float r=Math.Min(Radius*k,Math.Min(bounds.Width,bounds.Height)/2f);
      float d=r*2f;
      if(RoundTop&&DrawTopBorder){
       g.DrawArc(pen,bounds.X,bounds.Y,d,d,180,90);
       g.DrawLine(pen,bounds.X+r,bounds.Y,bounds.Right-r,bounds.Y);
       g.DrawArc(pen,bounds.Right-d,bounds.Y,d,d,270,90);
       g.DrawLine(pen,bounds.X,bounds.Y+r,bounds.X,bounds.Bottom);
       g.DrawLine(pen,bounds.Right,bounds.Y+r,bounds.Right,bounds.Bottom);
      }else if(RoundBottom&&DrawBottomBorder){
       g.DrawLine(pen,bounds.X,bounds.Y,bounds.X,bounds.Bottom-r);
       g.DrawLine(pen,bounds.Right,bounds.Y,bounds.Right,bounds.Bottom-r);
       g.DrawArc(pen,bounds.Right-d,bounds.Bottom-d,d,d,0,90);
       g.DrawLine(pen,bounds.Right-r,bounds.Bottom,bounds.X+r,bounds.Bottom);
       g.DrawArc(pen,bounds.X,bounds.Bottom-d,d,d,90,90);
      }else{
       if(DrawTopBorder)g.DrawLine(pen,bounds.X,bounds.Y,bounds.Right,bounds.Y);
       if(DrawBottomBorder)g.DrawLine(pen,bounds.X,bounds.Bottom,bounds.Right,bounds.Bottom);
       g.DrawLine(pen,bounds.X,bounds.Y,bounds.X,bounds.Bottom);
       g.DrawLine(pen,bounds.Right,bounds.Y,bounds.Right,bounds.Bottom);
      }
     }
    }
   }
  }
 }
}
