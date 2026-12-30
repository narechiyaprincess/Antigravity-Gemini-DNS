using System;
using System.Collections.Generic;
using System.ComponentModel;
using System.Diagnostics;
using System.Drawing;
using System.Drawing.Drawing2D;
using System.Linq;
using System.Runtime.InteropServices;
using System.Windows.Forms;

namespace AGDNS {

 internal sealed partial class PillButton:Surface{
  public bool OrbitToggle;public bool OrbitBusy;public Color OrbitInk=Theme.Muted;
  Color orbitFrom=Theme.Muted;Anim orbitFade;
  float orbitAngle;long orbitTick;bool orbitRunning;
  public void SetOrbit(bool waiting,Color ink){
   if(orbitFade==null)orbitFade=new Anim(this,1f,Theme.StatusMs);
   if(OrbitInk!=ink){orbitFrom=Theme.Mix(orbitFrom,OrbitInk,orbitFade.Value);OrbitInk=ink;orbitFade.To(0,true);orbitFade.To(1);}
   OrbitBusy=waiting;
   if(waiting&&!orbitRunning&&Motion.Enabled){orbitRunning=true;orbitTick=Stopwatch.GetTimestamp();Motion.Run(OrbitStep);}
   Invalidate();
  }
  bool OrbitStep(){
   if(IsDisposed||!OrbitBusy||!Motion.Enabled||!Visible||FindForm()?.WindowState==FormWindowState.Minimized){orbitRunning=false;return false;}
   long now=Stopwatch.GetTimestamp();orbitAngle+=(float)((now-orbitTick)*240d/Stopwatch.Frequency);orbitTick=now;Invalidate();return true;
  }
  protected override void OnVisibleChanged(EventArgs e){base.OnVisibleChanged(e);if(Visible&&OrbitBusy)SetOrbit(true,OrbitInk);}
  protected override void OnSizeChanged(EventArgs e){
   base.OnSizeChanged(e);
   if(!OrbitToggle||Width<=0||Height<=0)return;
   using(var path=new GraphicsPath()){
    float diameter=Math.Min(Width,Height)-1;
    path.AddEllipse((Width-diameter)/2,(Height-diameter)/2,diameter,diameter);
    var previous=Region;Region=new Region(path);previous?.Dispose();
   }
  }
  public Color Fill=Theme.Accent;Color fromFill=Theme.Accent;readonly Anim hoverA,downA,fillA;
  public PillButton(){Cursor=Cursors.Hand;Font=Theme.F(Theme.ActionPt,true);ForeColor=Color.White;hoverA=new Anim(this,0f,Theme.HoverMs);downA=new Anim(this,0f,Theme.PressMs);fillA=new Anim(this,1f,Theme.ColorMs);}
  // The label is kept here, not in the native window text: a button is only painted, and the native text of a window created late came back empty.
  string label="";
  [Browsable(false),DesignerSerializationVisibility(DesignerSerializationVisibility.Hidden)]public override string Text{get=>label;set{value=value??"";if(label==value)return;label=value;AccessibleName=value;OnTextChanged(EventArgs.Empty);}}
  Color CurrentFill=>Theme.Mix(fromFill,Fill,fillA.Value);
  public void SetFill(Color c){if(c==Fill)return;fromFill=CurrentFill;Fill=c;fillA.To(0f,true);fillA.To(1f);}
  protected override void OnMouseEnter(EventArgs e){if(Enabled)hoverA.To(1f);base.OnMouseEnter(e);}
  protected override void OnMouseLeave(EventArgs e){hoverA.To(0f);downA.To(0f);base.OnMouseLeave(e);}
  protected override void OnMouseDown(MouseEventArgs e){if(Enabled)downA.To(1f,!OrbitToggle);base.OnMouseDown(e);}
  protected override void OnMouseUp(MouseEventArgs e){downA.To(0f);base.OnMouseUp(e);}
  protected override void OnEnabledChanged(EventArgs e){if(!Enabled){hoverA.To(0f,true);downA.To(0f,true);}Cursor=Enabled?Cursors.Hand:Cursors.Default;Invalidate();base.OnEnabledChanged(e);}
  protected override void OnTextChanged(EventArgs e){AccessibleName=Text;Invalidate();base.OnTextChanged(e);}
  protected override bool IsInputKey(Keys k)=>k==Keys.Space||k==Keys.Enter||base.IsInputKey(k);
  internal void InvokeOnClickForDialog(){if(Enabled)OnClick(EventArgs.Empty);}
  protected override void OnKeyDown(KeyEventArgs e){if(OrbitToggle&&Enabled&&(e.KeyCode==Keys.Space||e.KeyCode==Keys.Enter))downA.To(1f);base.OnKeyDown(e);}
  protected override void OnKeyUp(KeyEventArgs e){if(e.KeyCode==Keys.Space||e.KeyCode==Keys.Enter){downA.To(0f);if(Enabled)OnClick(EventArgs.Empty);}base.OnKeyUp(e);}
  // Icon: unified 16-grid vector icon drawn before the text. Glyph: legacy icon-font character fallback.
  // Subtle: a quiet tinted button (dark fill, hairline border, coloured text) for an action that is available but should not shout.
  string glyph;bool subtle;IconKind icon;Color iconColor=Color.Empty;
  [Browsable(false),DesignerSerializationVisibility(DesignerSerializationVisibility.Hidden)]public string Glyph{get=>glyph;set{if(glyph!=value){glyph=value;Invalidate();}}}
  [Browsable(false),DesignerSerializationVisibility(DesignerSerializationVisibility.Hidden)]public IconKind Icon{get=>icon;set{if(icon!=value){icon=value;Invalidate();}}}
  [Browsable(false),DesignerSerializationVisibility(DesignerSerializationVisibility.Hidden)]public Color IconColor{get=>iconColor;set{if(iconColor!=value){iconColor=value;Invalidate();}}}
  [Browsable(false),DesignerSerializationVisibility(DesignerSerializationVisibility.Hidden)]public bool Subtle{get=>subtle;set{if(subtle!=value){subtle=value;Invalidate();}}}
  const TextFormatFlags One=TextFormatFlags.SingleLine|TextFormatFlags.NoPadding|TextFormatFlags.NoPrefix;
  static readonly System.Collections.Concurrent.ConcurrentDictionary<string,Font> GlyphFontCache=new();
  Font GlyphFont(){
   float k=K;
   float px=(float)Math.Round(Theme.LogicalPoints(Font,k)*.98f*k*96f/72f,1);
   string key=Theme.IconFont+"|px|"+px.ToString("0.0",System.Globalization.CultureInfo.InvariantCulture);
   return GlyphFontCache.GetOrAdd(key,_=>new Font(Theme.IconFont,px,GraphicsUnit.Pixel));
  }
  float IconBoxSize()=>Math.Clamp(Theme.LogicalPoints(Font,K)*1.45f,12f,16f)*K;
  float RadiusUnits()=>Height>=36*K?Theme.RadiusCtrl:Theme.RadiusMd;
  // Width the content needs in device pixels (text, icon/glyph, side padding); used to size the centred main button.
  public int PreferredWidth(){
   int w=TextRenderer.MeasureText(Text??"",Font,Size.Empty,One).Width;
   if(icon!=IconKind.None)w+=(int)Math.Ceiling(IconBoxSize())+(Text.Length>0?(int)(8*K):0);
   else if(!string.IsNullOrEmpty(Glyph)){var gf=GlyphFont();w+=TextRenderer.MeasureText(Glyph,gf,Size.Empty,One).Width+(int)(9*K);}
   return w+(int)(52*K);
  }
  internal int CompactWidth(){
   int w=TextRenderer.MeasureText(Text??"",Font,Size.Empty,One).Width;
   if(icon!=IconKind.None)w+=(int)Math.Ceiling(IconBoxSize())+(Text.Length>0?(int)(6*K):0);
   else if(!string.IsNullOrEmpty(Glyph)){var gf=GlyphFont();w+=TextRenderer.MeasureText(Glyph,gf,Size.Empty,One).Width+(int)(7*K);}
   return w+(int)Math.Ceiling(22*K);
  }

  protected override void OnPaint(PaintEventArgs e){
   var g=e.Graphics;g.SmoothingMode=SmoothingMode.AntiAlias;float k=K;
   if(OrbitToggle){
    float size=Math.Min(Width,Height)-10*k,press=3*k*downA.Value;
    var circle=new RectangleF((Width-size)/2+press,(Height-size)/2+press,size-2*press,size-2*press);
    using(var fill=new SolidBrush(Theme.Mix(Theme.Card,Theme.Soft,hoverA.Value)))g.FillEllipse(fill,circle);
    var circleInk=Theme.Mix(Theme.Mix(orbitFrom,OrbitInk,orbitFade?.Value??1f),Theme.Text,.22f*hoverA.Value);
    using(var pen=new Pen(Theme.Mix(Theme.Line,circleInk,.5f),2*k))g.DrawEllipse(pen,circle);
    using(var pen=new Pen(circleInk,3*k){StartCap=LineCap.Round,EndCap=LineCap.Round}){
     if(OrbitBusy)g.DrawArc(pen,circle,orbitAngle-90,95);else g.DrawEllipse(pen,circle);
    }
    Branding.DrawLogo(g,circle.X+size*.18f,circle.Y+size*.18f,circle.Width*.64f,OrbitInk==Theme.Green?1f:0f,-1,0,false);
    if(Focused&&ShowFocusCues)using(var pen=new Pen(Theme.Focus,2*k)){circle.Inflate(4*k,4*k);g.DrawEllipse(pen,circle);}
    return;
   }
   Color b=CurrentFill,ink=ForeColor,edge=Color.Empty,c=Color.Empty;
   bool customSurface=false;
   if(Theme.HighContrast){
    c=!Enabled?SystemColors.Control:downA.Value>.5f?SystemColors.Highlight:SystemColors.ButtonFace;
    ink=!Enabled?SystemColors.GrayText:downA.Value>.5f?SystemColors.HighlightText:SystemColors.ControlText;
    edge=!Enabled?SystemColors.GrayText:SystemColors.ControlText;
   }else if(!Enabled){
    c=subtle?Theme.Mix(Theme.Disabled,b,.08f):Theme.Disabled;
    ink=ForeColor==Theme.MutedDim?Theme.MutedDim:Theme.Mix(Theme.Muted,Theme.Disabled,.12f);
    edge=subtle?Theme.Mix(Theme.Line,b,.20f):Theme.Line;
   }else if(subtle){
    ink=ForeColor!=Color.White&&ForeColor!=Theme.Text?ForeColor:b==Theme.Red?Theme.Red:Theme.Mix(b,Color.White,.55f);
    if(b==Theme.Red){
     Color top=Theme.Mix(Theme.Bg,Theme.Danger,.24f+.12f*hoverA.Value);
     c=Theme.Mix(Theme.Bg,Theme.Danger,.14f+.08f*hoverA.Value);
     c=Theme.Mix(c,Color.Black,.14f*downA.Value);
     edge=Theme.Mix(Theme.Red,Theme.Bg,.36f-.18f*hoverA.Value);
     float radUnitsSub=RadiusUnits();float radSub=Math.Min(Height/2f,radUnitsSub*k);
     var rectSub=new RectangleF(.5f,.5f,Math.Max(1,Width-2),Math.Max(1,Height-2));
     using(var p=Theme.Round(rectSub,radSub)){
      Theme.FillGradientCard(g,p,rectSub,Theme.Mix(top,Color.Black,.14f*downA.Value),c);
      using(var pen=new Pen(edge,1f))g.DrawPath(pen,p);
     }
     if(ShowFocusCues)Theme.FocusRing(g,this,radUnitsSub);
     customSurface=true;
    }else{
     c=Theme.Mix(Theme.Mix(b,Theme.Bg,.82f),b,.16f*hoverA.Value);
     c=Theme.Mix(c,Color.Black,.14f*downA.Value);
     edge=Theme.Mix(b,Theme.Bg,.38f-.16f*hoverA.Value);
    }
   }else if(b==Theme.Accent){
    Color hovered=Theme.Mix(Theme.Accent,Theme.AccentHoverFill,hoverA.Value);
    c=Theme.Mix(hovered,Theme.AccentPressed,downA.Value);
    ink=Theme.ActionOn;
    edge=Theme.Mix(c,Theme.ActionOn,.08f);
   }else if(b==Theme.Danger){
    Color hovered=Theme.Mix(Theme.Danger,Theme.DangerHover,hoverA.Value);
    c=Theme.Mix(hovered,Theme.DangerPressed,downA.Value);
    ink=Theme.ActionOn;
    edge=Theme.Mix(c,Theme.ActionOn,.08f);
   }else if(b==Theme.Raised){
    Color hovered=Theme.Mix(Theme.Raised,Theme.NeutralHover,hoverA.Value);
    c=Theme.Mix(hovered,Theme.NeutralPressed,downA.Value);
    ink=ForeColor==Theme.Muted?Theme.Mix(Theme.Muted,Theme.Text,hoverA.Value):Theme.Text;
    edge=Theme.Mix(Theme.Line,Theme.BorderStrong,hoverA.Value);
   }else{
    Color hoverTint=b==Theme.GreenSolid?Theme.Green:b==Theme.AmberSolid?Theme.Amber:Theme.BorderStrong;
    Color hovered=Theme.Mix(b,hoverTint,.22f*hoverA.Value);
    Color pressTarget=b==Theme.GreenSolid?Theme.GreenPressed:b==Theme.AmberSolid?Theme.AmberPressed:Theme.Mix(b,Color.Black,.20f);
    c=Theme.Mix(hovered,pressTarget,downA.Value);
    edge=Theme.Mix(c,Color.White,.08f);
   }
   if(!customSurface){
    float radUnits=RadiusUnits();
    float rad=Math.Min(Height/2f,radUnits*k);
    var rect=new RectangleF(.5f,.5f,Math.Max(1,Width-2),Math.Max(1,Height-2));
    bool useGradient=Enabled&&!Theme.HighContrast&&!subtle&&(b==Theme.Accent||b==Theme.GreenSolid||b==Theme.Danger);
    using(var p=Theme.Round(rect,rad)){
     if(useGradient){
      Color top=Theme.Mix(c,Color.White,.08f*(1f-downA.Value));
      Color bot=Theme.Mix(c,Color.Black,.06f);
      Theme.FillGradientCard(g,p,rect,top,bot);
      if(Width>6){
       var saved=g.Save();g.SetClip(p,CombineMode.Intersect);
       using(var sheen=new Pen(Color.FromArgb((int)(38*(1f-downA.Value)),Color.White),1f))g.DrawLine(sheen,1f,1f,Width-2f,1f);
       g.Restore(saved);
      }
     }else{
      using(var br=new SolidBrush(c))g.FillPath(br,p);
      if(Enabled&&!Theme.HighContrast&&b==Theme.Raised&&Width>6){
       var saved=g.Save();g.SetClip(p,CombineMode.Intersect);
       using(var sheen=new Pen(Color.FromArgb(20,Color.White),1f))g.DrawLine(sheen,1f,1f,Width-2f,1f);
       g.Restore(saved);
      }
     }
     if(edge!=Color.Empty)using(var pen=new Pen(edge,1f))g.DrawPath(pen,p);
    }
    if(ShowFocusCues)Theme.FocusRing(g,this,radUnits);
   }
   var flags=TextFormatFlags.VerticalCenter|One;
   if(icon!=IconKind.None){
    float sz=IconBoxSize();
    Color ic=Enabled&&iconColor!=Color.Empty?iconColor:ink;
    if(string.IsNullOrEmpty(Text)){
     Icons.Draw(g,icon,new RectangleF((Width-sz)/2f,(Height-sz)/2f,sz,sz),ic);
     return;
    }
    int tw=TextRenderer.MeasureText(g,Text,Font,Size.Empty,One).Width,iw=(int)Math.Ceiling(sz),gap=(int)(8*k),pad=(int)(12*k);
    if(iw+gap+tw>Width-2*pad){gap=(int)Math.Max(4*k,5*k);pad=(int)Math.Max(6*k,7*k);}
    int total=iw+gap+tw,x0=Math.Max(pad,(Width-total)/2);
    Icons.Draw(g,icon,new RectangleF(x0,(Height-sz)/2f,sz,sz),ic);
    TextRenderer.DrawText(g,Text,Font,new Rectangle(x0+iw+gap,0,Math.Max(0,Width-(x0+iw+gap)-pad),Height),ink,flags|TextFormatFlags.EndEllipsis);
    return;
   }
   if(string.IsNullOrEmpty(Glyph)){
    int tw=TextRenderer.MeasureText(g,Text??"",Font,Size.Empty,One).Width;
    int padX=tw>Width-2*(int)Math.Round(10*k)?(int)Math.Round(6*k):(int)Math.Round(10*k);
    TextRenderer.DrawText(g,Text,Font,new Rectangle(padX,0,Math.Max(0,Width-2*padX),Height),ink,flags|TextFormatFlags.HorizontalCenter|TextFormatFlags.EndEllipsis);
    return;
   }
   // glyph and text are centred together as one group
   var gf=GlyphFont();
   {
    int tw=TextRenderer.MeasureText(g,Text??"",Font,Size.Empty,One).Width,gw=TextRenderer.MeasureText(g,Glyph,gf,Size.Empty,One).Width,gap=(int)(9*k);
    int total=gw+gap+tw,x0=Math.Max((int)(12*k),(Width-total)/2);
    TextRenderer.DrawText(g,Glyph,gf,new Rectangle(x0,0,gw,Height),ink,flags);
    TextRenderer.DrawText(g,Text,Font,new Rectangle(x0+gw+gap,0,Math.Max(0,Width-(x0+gw+gap)-(int)(12*k)),Height),ink,flags|TextFormatFlags.EndEllipsis);
   }
  }
 }

 internal sealed class ToggleRow:Surface{
  bool on;readonly Anim onA,hoverA;string sub;IconKind icon;bool divider,subWarnIcon;Color subColor=Theme.Muted;
  [Browsable(false),DesignerSerializationVisibility(DesignerSerializationVisibility.Hidden)]public bool ShowIconTile{get;set;}=true;
  [Browsable(false),DesignerSerializationVisibility(DesignerSerializationVisibility.Hidden)]public bool SubtitleWarningIcon{get=>subWarnIcon;set{if(subWarnIcon!=value){subWarnIcon=value;Invalidate();}}}
  [Browsable(false),DesignerSerializationVisibility(DesignerSerializationVisibility.Hidden)]public bool Checked{get=>on;set{if(on!=value){on=value;onA.To(on?1f:0f);AccessibilityNotifyClients(AccessibleEvents.StateChange,-1);CheckedChanged?.Invoke(this,EventArgs.Empty);}}}
  // Optional second line (what the switch does), an icon on the left and a hairline under the row (rows inside one card).
  [Browsable(false),DesignerSerializationVisibility(DesignerSerializationVisibility.Hidden)]public string Subtitle{get=>sub;set{if(sub!=value){sub=value;Invalidate();}}}
  [Browsable(false),DesignerSerializationVisibility(DesignerSerializationVisibility.Hidden)]public Color SubtitleColor{get=>subColor;set{if(subColor!=value){subColor=value;Invalidate();}}}
  [Browsable(false),DesignerSerializationVisibility(DesignerSerializationVisibility.Hidden)]public IconKind Icon{get=>icon;set{icon=value;Invalidate();}}
  [Browsable(false),DesignerSerializationVisibility(DesignerSerializationVisibility.Hidden)]public bool Divider{get=>divider;set{divider=value;Invalidate();}}
  public event EventHandler CheckedChanged;
  protected override AccessibleObject CreateAccessibilityInstance()=>new ToggleAccessible(this);
  sealed class ToggleAccessible:ControlAccessibleObject{
   readonly ToggleRow owner;public ToggleAccessible(ToggleRow c):base(c){owner=c;}
   public override AccessibleStates State=>base.State|(owner.Checked?AccessibleStates.Checked:AccessibleStates.None);
   public override string Value {get=>owner.Checked?"On":"Off";set{}}
   public override string DefaultAction=>L.En?"Toggle":"Переключить";
   public override void DoDefaultAction(){if(owner.Enabled)owner.Checked=!owner.Checked;}
  }
  public ToggleRow(){AccessibleRole=AccessibleRole.CheckButton;Cursor=Cursors.Hand;Font=Theme.FontBody();Height=40;onA=new Anim(this,0f,160);hoverA=new Anim(this,0f,Theme.HoverMs);}
  protected override void OnMouseEnter(EventArgs e){if(Enabled)hoverA.To(1f);base.OnMouseEnter(e);}
  protected override void OnMouseLeave(EventArgs e){hoverA.To(0f);base.OnMouseLeave(e);}
  protected override void OnClick(EventArgs e){if(Enabled)Checked=!Checked;base.OnClick(e);}
  protected override void OnEnabledChanged(EventArgs e){if(!Enabled)hoverA.To(0f,true);Cursor=Enabled?Cursors.Hand:Cursors.Default;Invalidate();base.OnEnabledChanged(e);}
  protected override void OnTextChanged(EventArgs e){AccessibleName=Text;Invalidate();base.OnTextChanged(e);}
  protected override bool IsInputKey(Keys k)=>k==Keys.Space||base.IsInputKey(k);
  protected override void OnKeyUp(KeyEventArgs e){if(e.KeyCode==Keys.Space&&Enabled)Checked=!Checked;base.OnKeyUp(e);}
  protected override void OnPaint(PaintEventArgs e){
   var g=e.Graphics;g.SmoothingMode=SmoothingMode.AntiAlias;float k=K,v=onA.Value;
   if(Enabled&&hoverA.Value>0)using(var hp=Theme.Round(new RectangleF(0,2*k,Math.Max(1,Width-1),Math.Max(1,Height-4*k)),Theme.RadiusMd*k))using(var hb=new SolidBrush(Color.FromArgb((int)(180*hoverA.Value),Theme.RowHover)))g.FillPath(hb,hp);
   int left=RowKit.Icon(g,icon,k,Height,Enabled,ShowIconTile);
   float w=40*k,h=22*k,x=Width-w-2*k,y=(Height-h)/2f;
   RowKit.Texts(g,Text,sub,Font,new Rectangle(left,0,Math.Max(1,(int)(x-left-8*k)),Height),Enabled?Theme.Text:Theme.Muted,Enabled?subColor:Theme.MutedDim,k,subWarnIcon&&!string.IsNullOrEmpty(sub));
   Color trackFill=Enabled?Theme.Mix(Theme.TrackOff,Theme.Accent,v):Theme.TrackDisabled;
   var trackRect=new RectangleF(x,y,w,h);
   using(var p=Theme.Round(trackRect,h/2f)){
    if(Enabled&&v>0.01f&&w>0&&h>0){
     Color top=Theme.Mix(trackFill,Theme.AccentHover,.35f*v);
     using(var b=new LinearGradientBrush(trackRect,top,trackFill,LinearGradientMode.Vertical))g.FillPath(b,p);
    }else{
     using(var b=new SolidBrush(trackFill))g.FillPath(b,p);
    }
    if(!Enabled||v<0.5f)using(var pen=new Pen(Enabled?Theme.Line:Theme.Divider,1f))g.DrawPath(pen,p);
   }
   float d=h-6*k,kx=x+3*k+(w-d-6*k)*v;
   using(var b=new SolidBrush(Enabled?Color.White:Theme.KnobDisabled))g.FillEllipse(b,kx,y+3*k,d,d);
   if(divider)RowKit.Divider(g,left,Width,Height,k);
   if(ShowFocusCues)Theme.FocusRing(g,this,Theme.RadiusMd);
  }
 }

 internal enum IconKind{None,Power,Tray,Minimize,Bell,Globe,Server,Compass,Download,Shield,Patch,Cli,Refresh,Undo,Copy,Search,Pulse,Stopwatch,Sliders,Terminal,Wrench,Info,Back,Close,Spark,Folder,Layers,Database,Award,Stop,Warning}

 internal enum ChevronDirection{Right,Down,Left,Up}

 // Line icons of one family: a 16-unit grid, 1.5 stroke, round caps and joins, about 12 units of ink. Each is drawn symmetrically about the middle of
 // the grid; Nudge only corrects the few shapes that carry more ink on one side (the bell, the cli prompt), measured by the self-test on the real pixels.
 internal static class Icons{
  public static PointF Nudge(IconKind k){
   switch(k){
    case IconKind.Bell:return new PointF(0f,-.35f);
    case IconKind.Download:return new PointF(0f,-1f);
    case IconKind.Cli:return new PointF(1.3f,-1.4f);
    case IconKind.Search:return new PointF(.6f,.5f);
    case IconKind.Refresh:return new PointF(-.3f,0f);
    case IconKind.Undo:return new PointF(.3f,0f);
    case IconKind.Wrench:return new PointF(-.6f,.5f);
    case IconKind.Stopwatch:return new PointF(0f,.4f);
    case IconKind.Back:return new PointF(.85f,0f);
    case IconKind.Warning:return new PointF(0f,-1.85f);
    default:return PointF.Empty;
   }
  }
  public static void DrawChevron(Graphics g,RectangleF box,Color ink,ChevronDirection dir=ChevronDirection.Right,float stroke=1.6f){
   float cx=box.X+box.Width/2f,cy=box.Y+box.Height/2f,r=Math.Min(box.Width,box.Height)*.28f;
   DrawChevron(g,cx,cy,r,ink,dir,stroke);
  }
  public static void DrawChevron(Graphics g,float cx,float cy,float halfSize,Color ink,ChevronDirection dir=ChevronDirection.Right,float stroke=1.6f){
   var old=g.SmoothingMode;g.SmoothingMode=SmoothingMode.AntiAlias;
   PointF[] pts;
   switch(dir){
    case ChevronDirection.Down:pts=new[]{new PointF(cx-halfSize,cy-halfSize*.5f),new PointF(cx,cy+halfSize*.5f),new PointF(cx+halfSize,cy-halfSize*.5f)};break;
    case ChevronDirection.Up:pts=new[]{new PointF(cx-halfSize,cy+halfSize*.5f),new PointF(cx,cy-halfSize*.5f),new PointF(cx+halfSize,cy+halfSize*.5f)};break;
    case ChevronDirection.Left:pts=new[]{new PointF(cx+halfSize*.5f,cy-halfSize),new PointF(cx-halfSize*.5f,cy),new PointF(cx+halfSize*.5f,cy+halfSize)};break;
    default:pts=new[]{new PointF(cx-halfSize*.5f,cy-halfSize),new PointF(cx+halfSize*.5f,cy),new PointF(cx-halfSize*.5f,cy+halfSize)};break;
   }
   using(var pen=new Pen(ink,stroke){StartCap=LineCap.Round,EndCap=LineCap.Round,LineJoin=LineJoin.Round})g.DrawLines(pen,pts);
   g.SmoothingMode=old;
  }
  public static void Draw(Graphics g,IconKind kind,RectangleF box,Color ink){
   if(kind==IconKind.None||box.Width<=0||box.Height<=0)return;
   var saved=g.Save();var sm=g.SmoothingMode;var po=g.PixelOffsetMode;g.SmoothingMode=SmoothingMode.AntiAlias;g.PixelOffsetMode=PixelOffsetMode.Half;   // Half: coordinates are pixel edges, so a shape centred on the tile is centred on its pixels
   float s=box.Width/16f;var nd=Nudge(kind);
   g.TranslateTransform(box.X,box.Y);g.ScaleTransform(s,s);g.TranslateTransform(nd.X,nd.Y);
   using(var pen=new Pen(ink,1.5f){StartCap=LineCap.Round,EndCap=LineCap.Round,LineJoin=LineJoin.Round})using(var fill=new SolidBrush(ink)) {
    switch(kind) {
     case IconKind.Power:
      g.DrawArc(pen,new RectangleF(3f,3.4f,10f,10f),-55f,290f);
      g.DrawLine(pen,8f,1.9f,8f,7.4f);
      break;
     case IconKind.Tray:   // a window over its taskbar, with one small icon in the tray corner
      using(var p=Theme.Round(new RectangleF(1.5f,2.5f,13f,11f),2.2f))g.DrawPath(pen,p);
      g.DrawLine(pen,1.5f,10f,14.5f,10f);
      g.FillEllipse(fill,10.6f,11.05f,1.9f,1.9f);
      break;
     case IconKind.Minimize:   // a window with a chevron that folds it away
      using(var p=Theme.Round(new RectangleF(1.5f,2.5f,13f,11f),2.2f))g.DrawPath(pen,p);
      g.DrawLine(pen,1.5f,5.9f,14.5f,5.9f);
      g.DrawLines(pen,new[]{new PointF(5.4f,8.4f),new PointF(8f,11f),new PointF(10.6f,8.4f)});
      break;
     case IconKind.Bell:
      using(var bell=new GraphicsPath()){
       bell.AddBezier(3.2f,11.2f,4.4f,10.2f,4.6f,8.8f,4.6f,6.6f);
       bell.AddBezier(4.6f,6.6f,4.6f,4.4f,6.1f,3.3f,8f,3.3f);
       bell.AddBezier(8f,3.3f,9.9f,3.3f,11.4f,4.4f,11.4f,6.6f);
       bell.AddBezier(11.4f,6.6f,11.4f,8.8f,11.6f,10.2f,12.8f,11.2f);
       bell.CloseFigure();g.DrawPath(pen,bell);
      }
      g.DrawLine(pen,8f,1.7f,8f,3.3f);
      g.DrawArc(pen,new RectangleF(6.2f,10.6f,3.6f,3.2f),0f,180f);
      break;
     case IconKind.Globe:
      g.DrawEllipse(pen,1.8f,1.8f,12.4f,12.4f);
      g.DrawEllipse(pen,5.1f,1.8f,5.8f,12.4f);
      g.DrawLine(pen,1.8f,8f,14.2f,8f);
      break;
     case IconKind.Server:
      using(var a=Theme.Round(new RectangleF(1.7f,2.2f,12.6f,4.6f),1.7f))g.DrawPath(pen,a);
      using(var b=Theme.Round(new RectangleF(1.7f,9.2f,12.6f,4.6f),1.7f))g.DrawPath(pen,b);
      g.FillEllipse(fill,3.7f,3.6f,1.8f,1.8f);g.FillEllipse(fill,3.7f,10.6f,1.8f,1.8f);
      break;
     case IconKind.Compass:
      g.DrawEllipse(pen,1.7f,1.7f,12.6f,12.6f);
      g.FillPolygon(fill,new[]{new PointF(10.9f,5.1f),new PointF(8.9f,9f),new PointF(5.1f,10.9f),new PointF(7.1f,7f)});
      break;
     case IconKind.Shield:   // a shield with a tick: the program runs with administrator rights
      using(var sh=new GraphicsPath()){
       sh.AddBezier(8f,1.8f,10.2f,3.4f,12f,3.6f,13.4f,3.7f);
       sh.AddBezier(13.4f,3.7f,13.4f,9.6f,11.6f,12.4f,8f,14.2f);
       sh.AddBezier(8f,14.2f,4.4f,12.4f,2.6f,9.6f,2.6f,3.7f);
       sh.AddBezier(2.6f,3.7f,4f,3.6f,5.8f,3.4f,8f,1.8f);
       sh.CloseFigure();g.DrawPath(pen,sh);
      }
      g.DrawLines(pen,new[]{new PointF(5.6f,8f),new PointF(7.3f,9.7f),new PointF(10.6f,6.1f)});
      break;
     case IconKind.Download:   // an arrow into a line
      g.DrawLine(pen,8f,2.5f,8f,10.4f);
      g.DrawLines(pen,new[]{new PointF(4.5f,7f),new PointF(8f,10.5f),new PointF(11.5f,7f)});
      g.DrawLine(pen,4.5f,13.5f,11.5f,13.5f);
      break;
     case IconKind.Patch:   // symmetric tile with patch bars
      using(var b=Theme.Round(new RectangleF(2.5f,2.5f,11f,11f),2.5f))g.DrawPath(pen,b);
      g.DrawLine(pen,5.2f,6.3f,10.8f,6.3f);
      g.DrawLine(pen,5.2f,9.7f,10.8f,9.7f);
      break;
     case IconKind.Cli:   // >_ prompt
      g.DrawLines(pen,new[]{new PointF(2.3f,4.2f),new PointF(6.7f,8.0f),new PointF(2.3f,11.8f)});
      g.DrawLine(pen,8.3f,11.8f,13.7f,11.8f);
      break;
     case IconKind.Refresh:   // circular open arrow
      g.DrawArc(pen,new RectangleF(2.4f,2.4f,11.2f,11.2f),-40f,290f);
      g.DrawLines(pen,new[]{new PointF(9.6f,3.0f),new PointF(12.2f,4.1f),new PointF(12.8f,1.4f)});
      break;
     case IconKind.Undo:   // counter-clockwise rollback arrow (exact mirror of Refresh)
      g.DrawArc(pen,new RectangleF(2.4f,2.4f,11.2f,11.2f),-70f,290f);
      g.DrawLines(pen,new[]{new PointF(6.4f,3.0f),new PointF(3.8f,4.1f),new PointF(3.2f,1.4f)});
      break;
     case IconKind.Copy:   // overlapping rounded cards
      using(var back=new GraphicsPath()){
       back.AddLine(2.4f,10.0f,2.4f,3.9f);
       back.AddArc(2.4f,2.4f,3.0f,3.0f,180,90);
       back.AddLine(3.9f,2.4f,10.0f,2.4f);
       g.DrawPath(pen,back);
      }
      using(var front=Theme.Round(new RectangleF(5.4f,5.4f,8.2f,8.2f),1.8f))g.DrawPath(pen,front);
      break;
     case IconKind.Search:   // magnifying glass
      g.DrawEllipse(pen,2.2f,2.2f,8.8f,8.8f);
      g.DrawLine(pen,9.9f,9.9f,13.6f,13.6f);
      break;
     case IconKind.Pulse:   // activity waveform
      g.DrawLines(pen,new[]{new PointF(1.8f,8f),new PointF(4.6f,8f),new PointF(6.3f,3.2f),new PointF(9.7f,12.8f),new PointF(11.4f,8f),new PointF(14.2f,8f)});
      break;
     case IconKind.Stopwatch:   // timer dial with top button and hand
      g.DrawLine(pen,6.4f,1.8f,9.6f,1.8f);
      g.DrawLine(pen,8f,1.8f,8f,3.4f);
      g.DrawEllipse(pen,3.0f,3.4f,10.0f,10.0f);
      g.DrawLine(pen,8f,8.4f,10.4f,6.2f);
      break;
     case IconKind.Sliders:   // three horizontal settings tracks
      g.DrawLine(pen,2.2f,3.6f,4.4f,3.6f);g.DrawEllipse(pen,4.4f,2.3f,2.6f,2.6f);g.DrawLine(pen,7.0f,3.6f,13.8f,3.6f);
      g.DrawLine(pen,2.2f,8.0f,9.0f,8.0f);g.DrawEllipse(pen,9.0f,6.7f,2.6f,2.6f);g.DrawLine(pen,11.6f,8.0f,13.8f,8.0f);
      g.DrawLine(pen,2.2f,12.4f,5.4f,12.4f);g.DrawEllipse(pen,5.4f,11.1f,2.6f,2.6f);g.DrawLine(pen,8.0f,12.4f,13.8f,12.4f);
      break;
     case IconKind.Terminal:   // framed console prompt
      using(var p=Theme.Round(new RectangleF(1.8f,2.5f,12.4f,11f),2.2f))g.DrawPath(pen,p);
      g.DrawLines(pen,new[]{new PointF(4.4f,5.8f),new PointF(6.8f,8.0f),new PointF(4.4f,10.2f)});
      g.DrawLine(pen,8.2f,10.2f,11.6f,10.2f);
      break;
     case IconKind.Wrench:   // repair wrench
      g.DrawLine(pen,3.1f,12.9f,7.9f,8.1f);
      g.DrawArc(pen,new RectangleF(7.3f,2.5f,6.0f,6.0f),-5f,280f);
      break;
     case IconKind.Info:   // circle with i
      g.DrawEllipse(pen,2.0f,2.0f,12.0f,12.0f);
      g.FillEllipse(fill,7.1f,4.4f,1.8f,1.8f);
      g.DrawLine(pen,8f,7.4f,8f,11.4f);
      break;
     case IconKind.Back:   // left arrow
      g.DrawLine(pen,2.6f,8f,13.4f,8f);
      g.DrawLines(pen,new[]{new PointF(7.2f,3.4f),new PointF(2.6f,8f),new PointF(7.2f,12.6f)});
      break;
     case IconKind.Close:   // crisp X
      g.DrawLine(pen,2.8f,2.8f,13.2f,13.2f);
      g.DrawLine(pen,13.2f,2.8f,2.8f,13.2f);
      break;
     case IconKind.Spark:   // 4-point sparkle
      using(var sp=new GraphicsPath()){
       sp.AddPolygon(new[]{new PointF(8f,1.8f),new PointF(9.6f,6.4f),new PointF(14.2f,8f),new PointF(9.6f,9.6f),new PointF(8f,14.2f),new PointF(6.4f,9.6f),new PointF(1.8f,8f),new PointF(6.4f,6.4f)});
       g.DrawPath(pen,sp);
      }
      break;
     case IconKind.Folder:   // rounded folder
      using(var fp=new GraphicsPath()){
       fp.AddLine(2.0f,4.5f,2.0f,12.5f);
       fp.AddArc(2.0f,10.5f,2.6f,2.6f,180,-90);
       fp.AddLine(3.3f,13.1f,12.7f,13.1f);
       fp.AddArc(11.4f,10.5f,2.6f,2.6f,90,-90);
       fp.AddLine(14.0f,11.8f,14.0f,5.6f);
       fp.AddArc(11.4f,4.3f,2.6f,2.6f,0,-90);
       fp.AddLine(12.7f,4.3f,7.8f,4.3f);
       fp.AddLine(6.4f,2.9f,3.3f,2.9f);
       fp.AddArc(2.0f,2.9f,2.6f,2.6f,270,-90);
       fp.CloseFigure();
       g.DrawPath(pen,fp);
      }
      break;
     case IconKind.Layers:   // stacked layers
      g.DrawPolygon(pen,new[]{new PointF(8f,2.1f),new PointF(13.8f,5.1f),new PointF(8f,8.1f),new PointF(2.2f,5.1f)});
      g.DrawLines(pen,new[]{new PointF(2.2f,8.0f),new PointF(8f,11.0f),new PointF(13.8f,8.0f)});
      g.DrawLines(pen,new[]{new PointF(2.2f,10.9f),new PointF(8f,13.9f),new PointF(13.8f,10.9f)});
      break;
     case IconKind.Database:   // cylindrical database
      g.DrawEllipse(pen,2.6f,2.0f,10.8f,3.4f);
      g.DrawLine(pen,2.6f,3.7f,2.6f,12.3f);
      g.DrawLine(pen,13.4f,3.7f,13.4f,12.3f);
      g.DrawArc(pen,2.6f,6.3f,10.8f,3.4f,0f,180f);
      g.DrawArc(pen,2.6f,10.6f,10.8f,3.4f,0f,180f);
      break;
     case IconKind.Award:   // medal with ribbons
      g.DrawEllipse(pen,3.6f,2.0f,8.8f,8.8f);
      g.DrawLines(pen,new[]{new PointF(5.6f,10.2f),new PointF(4.8f,14.0f),new PointF(8f,12.4f),new PointF(11.2f,14.0f),new PointF(10.4f,10.2f)});
      break;
     case IconKind.Stop:   // rounded square stop symbol
      using(var stp=Theme.Round(new RectangleF(2.2f,2.2f,11.6f,11.6f),2.2f))g.DrawPath(pen,stp);
      break;
     case IconKind.Warning:   // crisp warning triangle with exclamation mark
      using(var wp=new GraphicsPath()){
       wp.AddLines(new[]{new PointF(8f,2.1f),new PointF(14.1f,13.3f),new PointF(1.9f,13.3f)});
       wp.CloseFigure();
       g.DrawPath(pen,wp);
      }
      g.DrawLine(pen,8f,6.2f,8f,9.4f);
      g.FillEllipse(fill,7.1f,10.7f,1.8f,1.8f);
      break;
    }
   }
   g.SmoothingMode=sm;g.PixelOffsetMode=po;g.Restore(saved);
  }
 }

 // Shared drawing of list rows (settings, links): a small rounded icon tile, a title with an optional muted second line, a hairline divider.
 internal static class RowKit{
  // The tile and the line icon inside it. The icon is drawn by code on a 16-unit grid and centred on the tile's middle, so every tile looks the same
  // at every scale (no font metrics, no dependence on which icon font Windows has).
  public static readonly Color TileFill=Theme.IconTileBg;
  public static int Icon(Graphics g,IconKind icon,float k,int h,bool enabled,bool tile=true)=>Icon(g,icon,k,h,enabled,tile,Color.Empty,Color.Empty);
  public static int Icon(Graphics g,IconKind icon,float k,int h,bool enabled,bool tile,Color tileFill,Color tileInk){
   if(icon==IconKind.None)return 0;
   float box=16*k;
   if(!tile){
    Color ink=tileInk!=Color.Empty&&enabled?tileInk:(enabled?Theme.Muted:Theme.MutedDim);
    Icons.Draw(g,icon,new RectangleF(2*k,(h-box)/2f,box,box),ink);
    return (int)(26*k);
   }
   float s=26*k,y=(h-s)/2f;
   using(var p=Theme.Round(new RectangleF(0,y,s,s),Theme.RadiusSm*k))using(var b=new SolidBrush(TileFill))g.FillPath(b,p);
   Icons.Draw(g,icon,new RectangleF((s-box)/2f,y+(s-box)/2f,box,box),enabled?(tileInk!=Color.Empty?tileInk:Theme.IconInk):Theme.MutedDim);
   return (int)(s+8*k);
  }
  public static void Texts(Graphics g,string title,string sub,Font font,Rectangle r,Color ink,Color subInk,float k,bool subWarningIcon=false){
   if(r.Width<=0||r.Height<=0)return;
   const TextFormatFlags f=TextFormatFlags.SingleLine|TextFormatFlags.NoPadding|TextFormatFlags.EndEllipsis;
   const TextFormatFlags m=TextFormatFlags.SingleLine|TextFormatFlags.NoPadding;
   Font fitTitle=null;
   try{
    if(!string.IsNullOrEmpty(title)&&TextRenderer.MeasureText(g,title,font,Size.Empty,m).Width>r.Width)
     fitTitle=Theme.Fit(g,title,Theme.LogicalPoints(font,k),Theme.MicroPt,r.Width,Theme.IsBoldWeight(font),scale:k);
    var tf=fitTitle??font;
    if(string.IsNullOrEmpty(sub)){TextRenderer.DrawText(g,title,tf,r,ink,f|TextFormatFlags.VerticalCenter);return;}
    Font fitSub=null;
    using(var baseSf=Theme.PaintFont(7.5f,k)){
     try{
      int warnOff=subWarningIcon?(int)Math.Round(13*k):0;
      int subW=Math.Max(1,r.Width-warnOff);
      if(TextRenderer.MeasureText(g,sub,baseSf,Size.Empty,m).Width>subW)
       fitSub=Theme.Fit(g,sub,7.5f,6.75f,subW,scale:k);
      var sf=fitSub??baseSf;
      int th=TextRenderer.MeasureText(g,"Ag",tf,Size.Empty,f).Height,sh=TextRenderer.MeasureText(g,"Ag",sf,Size.Empty,f).Height,gap=(int)(1*k);
      int top=r.Y+(r.Height-th-sh-gap)/2;
      TextRenderer.DrawText(g,title,tf,new Rectangle(r.X,top,r.Width,th),ink,f);
      if(subWarningIcon){
       float wsz=10.5f*k;
       Icons.Draw(g,IconKind.Warning,new RectangleF(r.X,top+th+gap+(sh-wsz)/2f,wsz,wsz),subInk);
      }
      TextRenderer.DrawText(g,sub,sf,new Rectangle(r.X+warnOff,top+th+gap,subW,sh),subInk,f);
     }finally{fitSub?.Dispose();}
    }
   }finally{fitTitle?.Dispose();}
  }
  public static void Divider(Graphics g,int left,int width,int height,float k){using(var pen=new Pen(Theme.Divider))g.DrawLine(pen,left,height-1,width,height-1);}
 }

 // One muted line of a settings card that holds a file path: the middle of the path gives way when it is too long, the file name stays.
 internal sealed class PathLabel:Surface{
  public bool Divider;
  [Browsable(false),DesignerSerializationVisibility(DesignerSerializationVisibility.Hidden)]public int RightReserve=86;
  public PathLabel(){Font=Theme.FontMeta();}
  protected override void OnTextChanged(EventArgs e){AccessibleName=Text;Invalidate();base.OnTextChanged(e);}
  protected override void OnPaint(PaintEventArgs e){
   var g=e.Graphics;float k=K;int left=(int)(34*k);
   TextRenderer.DrawText(g,Text,Font,new Rectangle(left,0,Math.Max(0,Width-left-(int)(RightReserve*k)),Height),Theme.Muted,TextFormatFlags.VerticalCenter|TextFormatFlags.SingleLine|TextFormatFlags.NoPadding|TextFormatFlags.PathEllipsis);
   if(Divider)RowKit.Divider(g,left,Width,Height,k);if(ShowFocusCues)Theme.FocusRing(g,this,Theme.RadiusMd);
  }
 }

 // A clickable list row: icon (a vector icon or the Telegram mark), title, muted second line, chevron. Used for links and for opening an editor.
 internal sealed partial class LinkRow:Surface{
  public enum Mark{Glyph,Telegram}
  public Mark Kind=Mark.Glyph;public IconKind Icon;public bool Divider,ShowChevron=true;string sub,rightVal="";readonly Anim hoverA;
  [Browsable(false),DesignerSerializationVisibility(DesignerSerializationVisibility.Hidden)]public bool ShowIconTile{get;set;}=true;
  [Browsable(false),DesignerSerializationVisibility(DesignerSerializationVisibility.Hidden)]public Color IconTileFill{get;set;}=Color.Empty;
  [Browsable(false),DesignerSerializationVisibility(DesignerSerializationVisibility.Hidden)]public Color IconTileInk{get;set;}=Color.Empty;
  [Browsable(false),DesignerSerializationVisibility(DesignerSerializationVisibility.Hidden)]public bool DangerAccent{get;set;}
  [Browsable(false),DesignerSerializationVisibility(DesignerSerializationVisibility.Hidden)]public string Subtitle{get=>sub;set{if(sub!=value){sub=value;Invalidate();}}}
  [Browsable(false),DesignerSerializationVisibility(DesignerSerializationVisibility.Hidden)]public string RightValue{get=>rightVal;set{value=value??"";if(rightVal!=value){rightVal=value;Invalidate();}}}
  internal bool Expanded;
  public LinkRow(){AccessibleRole=AccessibleRole.Link;Cursor=Cursors.Hand;Font=Theme.F(Theme.RowTitlePt,true);Height=48;hoverA=new Anim(this,0f,Theme.HoverMs);}
  protected override void OnMouseEnter(EventArgs e){if(Enabled&&ShowChevron)hoverA.To(1f);base.OnMouseEnter(e);}
  protected override void OnMouseLeave(EventArgs e){hoverA.To(0f);base.OnMouseLeave(e);}
  protected override void OnEnabledChanged(EventArgs e){if(!Enabled)hoverA.To(0f,true);Cursor=Enabled&&ShowChevron?Cursors.Hand:Cursors.Default;Invalidate();base.OnEnabledChanged(e);}
  protected override void OnTextChanged(EventArgs e){AccessibleName=Text;Invalidate();base.OnTextChanged(e);}
  protected override bool IsInputKey(Keys k)=>k==Keys.Space||k==Keys.Enter||base.IsInputKey(k);
  protected override void OnKeyUp(KeyEventArgs e){if(Enabled&&(e.KeyCode==Keys.Space||e.KeyCode==Keys.Enter))OnClick(EventArgs.Empty);base.OnKeyUp(e);}
  protected override void OnClick(EventArgs e){if(!Enabled)return;base.OnClick(e);}

  protected override void OnPaint(PaintEventArgs e){
   var g=e.Graphics;g.SmoothingMode=SmoothingMode.AntiAlias;float k=K;
   if(Enabled&&hoverA.Value>0&&ShowChevron)using(var p=Theme.Round(new RectangleF(0,2*k,Math.Max(1,Width-1),Math.Max(1,Height-4*k)),Theme.RadiusMd*k))using(var b=new SolidBrush(Color.FromArgb((int)(200*hoverA.Value),Theme.RowHover)))g.FillPath(b,p);
   int left;
   if(Kind==Mark.Telegram){float s=26*k;Branding.DrawTelegram(g,new RectangleF(0,(Height-s)/2f,s,s));left=(int)(s+8*k);}
   else left=RowKit.Icon(g,Icon,k,Height,Enabled,ShowIconTile,IconTileFill,DangerAccent&&IconTileInk==Color.Empty?Theme.Red:IconTileInk);
   int rightReserve=(int)Math.Round((ShowChevron?24:4)*k);
   if(!string.IsNullOrEmpty(rightVal)){
    using(var rf=Theme.PaintFont(9f,k)){
     int maxValW=Math.Max(1,(int)(Width*0.42f));
     int tw=Math.Min(maxValW,TextRenderer.MeasureText(g,rightVal,rf,Size.Empty,TextFormatFlags.SingleLine|TextFormatFlags.NoPadding).Width);
     int vx=Width-(ShowChevron?(int)(20*k):rightReserve)-tw;
     TextRenderer.DrawText(g,rightVal,rf,new Rectangle(vx,0,tw,(int)Height),Enabled?Theme.Muted:Theme.MutedDim,TextFormatFlags.VerticalCenter|TextFormatFlags.SingleLine|TextFormatFlags.NoPadding|TextFormatFlags.EndEllipsis|TextFormatFlags.Right);
     rightReserve=Width-vx+(int)(8*k);
    }
   }
   Color titleInk=!Enabled?Theme.Muted:DangerAccent?Theme.Red:Theme.Text;
   RowKit.Texts(g,Text,sub,Font,new Rectangle(left,0,Math.Max(1,(int)(Width-left-rightReserve)),Height),titleInk,Enabled?Theme.Muted:Theme.MutedDim,k);
   if(ShowChevron){
    Color chevInk=Enabled?Theme.Mix(Theme.Muted,DangerAccent?Theme.Red:Theme.Text,hoverA.Value):Theme.MutedDim;
    Icons.DrawChevron(g,new RectangleF(Width-16*k+1.5f*k*hoverA.Value,(Height-12*k)/2f,12*k,12*k),chevInk,Expanded?ChevronDirection.Down:ChevronDirection.Right,1.5f*k);
   }
   if(Divider)RowKit.Divider(g,left,Width,Height,k);if(ShowFocusCues)Theme.FocusRing(g,this,Theme.RadiusMd);
  }
 }

 // Lightweight custom dark vertical scrollbar (6px visual capsule thumb in a comfortable hit target) for multiline TextBox views.
 internal sealed class DarkVScrollBar:Surface{
  const int WM_VSCROLL=0x0115,WM_MOUSEWHEEL=0x020A,WM_KEYDOWN=0x0100,WM_SETFONT=0x0030;
  const int EM_GETFIRSTVISIBLELINE=0x00CE,EM_GETLINECOUNT=0x00BA,EM_LINESCROLL=0x00B6,EM_REPLACESEL=0x00C2,EM_GETRECT=0x00B2;
  const int EM_GETSCROLLPOS=0x04DD,EM_SETSCROLLPOS=0x04DE;
  [StructLayout(LayoutKind.Sequential)]struct RECT{public int Left,Top,Right,Bottom;}
  [StructLayout(LayoutKind.Sequential)]struct POINT{public int X,Y;}
  [DllImport("user32.dll")]static extern IntPtr SendMessage(IntPtr hwnd,int msg,IntPtr wParam,IntPtr lParam);
  [DllImport("user32.dll")]static extern IntPtr SendMessage(IntPtr hwnd,int msg,IntPtr wParam,ref RECT rect);
  [DllImport("user32.dll")]static extern IntPtr SendMessage(IntPtr hwnd,int msg,IntPtr wParam,ref POINT pt);

  TextBoxBase target;TextBoxWatcher watcher;
  int totalLines=1,visibleLines=1,firstLine;
  int pixelContentH,pixelViewportH=1,pixelScrollY;
  double wheelRemainderPx;
  int lastWheelSign;
  bool hoverThumb,dragging;int dragOffsetY;

  [Browsable(false),DesignerSerializationVisibility(DesignerSerializationVisibility.Hidden)]public bool SmoothPixelScroll{get;set;}
  [Browsable(false),DesignerSerializationVisibility(DesignerSerializationVisibility.Hidden)]public float WheelPixelsPerNotch{get;set;}=24f;
  bool UsePixelScroll=>SmoothPixelScroll&&target is RichTextBox;

  public DarkVScrollBar(){SetStyle(ControlStyles.Selectable,false);TabStop=false;Cursor=Cursors.Default;Width=10;}

  public static DarkVScrollBar Attach(TextBoxBase box){
   var bar=new DarkVScrollBar();
   bar.Bind(box);
   return bar;
  }

  public void Bind(TextBoxBase box){
   if(target==box)return;
   if(watcher!=null){watcher.Detach();watcher=null;}
   if(target!=null){
    target.TextChanged-=OnTargetChanged;
    target.SizeChanged-=OnTargetChanged;
    target.KeyUp-=OnTargetKeyUp;
    target.MouseUp-=OnTargetMouseUp;
    target.FontChanged-=OnTargetChanged;
   }
   target=box;
   wheelRemainderPx=0;lastWheelSign=0;
   if(target==null){SyncFromTarget();return;}
   if(target is TextBox tb)tb.ScrollBars=ScrollBars.None;
   else if(target is RichTextBox rtb)rtb.ScrollBars=RichTextBoxScrollBars.None;
   target.TextChanged+=OnTargetChanged;
   target.SizeChanged+=OnTargetChanged;
   target.KeyUp+=OnTargetKeyUp;
   target.MouseUp+=OnTargetMouseUp;
   target.FontChanged+=OnTargetChanged;
   watcher=new TextBoxWatcher(this,target);
   SyncFromTarget();
  }

  protected override void Dispose(bool disposing){
   if(disposing){
    if(watcher!=null){watcher.Detach();watcher=null;}
    if(target!=null){
     target.TextChanged-=OnTargetChanged;
     target.SizeChanged-=OnTargetChanged;
     target.KeyUp-=OnTargetKeyUp;
     target.MouseUp-=OnTargetMouseUp;
     target.FontChanged-=OnTargetChanged;
     target=null;
    }
   }
   base.Dispose(disposing);
  }

  void OnTargetChanged(object s,EventArgs e)=>SyncFromTarget();
  void OnTargetKeyUp(object s,KeyEventArgs e)=>SyncFromTarget();
  void OnTargetMouseUp(object s,MouseEventArgs e)=>SyncFromTarget();

  internal bool NeedsScroll=>UsePixelScroll?(pixelContentH>pixelViewportH):(totalLines>visibleLines);
  internal int ScrollPositionPx=>UsePixelScroll?pixelScrollY:firstLine;
  internal int MaxScrollPx=>UsePixelScroll?Math.Max(0,pixelContentH-pixelViewportH):Math.Max(0,totalLines-visibleLines);

  int GetRichScrollY(){
   if(target==null||!target.IsHandleCreated)return 0;
   var pt=new POINT();
   SendMessage(target.Handle,EM_GETSCROLLPOS,IntPtr.Zero,ref pt);
   return Math.Max(0,pt.Y);
  }

  void SetRichScrollY(int y){
   if(target==null||!target.IsHandleCreated)return;
   int maxPx=Math.Max(0,pixelContentH-pixelViewportH);
   var pt=new POINT{X=0,Y=Math.Clamp(y,0,maxPx)};
   SendMessage(target.Handle,EM_SETSCROLLPOS,IntPtr.Zero,ref pt);
  }

  public void ScrollToTop(){
   wheelRemainderPx=0;lastWheelSign=0;
   if(target==null||target.IsDisposed||!target.IsHandleCreated){SyncFromTarget();return;}
   if(UsePixelScroll){
    var pt=new POINT{X=0,Y=0};
    SendMessage(target.Handle,EM_SETSCROLLPOS,IntPtr.Zero,ref pt);
    SyncFromTarget();
   }else{
    ScrollToFirstLine(0);
   }
  }

  public void SyncFromTarget(){
   if(target==null||target.IsDisposed||!target.IsHandleCreated){totalLines=1;visibleLines=1;firstLine=0;pixelContentH=0;pixelViewportH=1;pixelScrollY=0;UpdateVisibility();return;}
   var rc=new RECT();SendMessage(target.Handle,EM_GETRECT,IntPtr.Zero,ref rc);
   int rectH=rc.Bottom>rc.Top?rc.Bottom-rc.Top:target.ClientSize.Height;
   int lineH=Math.Max(1,TextRenderer.MeasureText("Ag",target.Font,Size.Empty,TextFormatFlags.NoPadding).Height);
   if(UsePixelScroll&&target is RichTextBox rtb){
    int curY=GetRichScrollY();
    int vpH=Math.Max(1,rectH);
    int len=rtb.TextLength;
    int contentH=0;
    if(len>0){
     int lastIdx=len-1;
     int lastY=rtb.GetPositionFromCharIndex(lastIdx).Y;
     if(lastIdx>0)lastY=Math.Max(lastY,rtb.GetPositionFromCharIndex(lastIdx-1).Y);
     int tailH=(int)Math.Ceiling(lineH*1.35f)+(int)Math.Ceiling(5f*K);
     contentH=Math.Max(0,curY+lastY+tailH);
    }
    pixelViewportH=vpH;
    pixelContentH=contentH;
    int maxPx=Math.Max(0,pixelContentH-pixelViewportH);
    pixelScrollY=Math.Clamp(curY,0,maxPx);
    totalLines=Math.Max(1,(int)Math.Ceiling(pixelContentH/(double)lineH));
    visibleLines=Math.Max(1,(int)Math.Floor(pixelViewportH/(double)lineH));
    firstLine=Math.Clamp((int)Math.Round(pixelScrollY/(double)lineH),0,Math.Max(0,totalLines-visibleLines));
    UpdateVisibility();
    Invalidate();
    return;
   }
   int lines=Math.Max(1,(int)SendMessage(target.Handle,EM_GETLINECOUNT,IntPtr.Zero,IntPtr.Zero));
   int first=Math.Max(0,(int)SendMessage(target.Handle,EM_GETFIRSTVISIBLELINE,IntPtr.Zero,IntPtr.Zero));
   if(lines>1){
    int idx0=target.GetFirstCharIndexFromLine(0),idx1=target.GetFirstCharIndexFromLine(1);
    if(idx0>=0&&idx1>idx0){
     int step=target.GetPositionFromCharIndex(idx1).Y-target.GetPositionFromCharIndex(idx0).Y;
     if(step>0)lineH=step;
    }
   }
   int vis=Math.Max(1,rectH/lineH);
   totalLines=lines;visibleLines=vis;firstLine=Math.Clamp(first,0,Math.Max(0,lines-vis));
   UpdateVisibility();
   Invalidate();
  }

  void UpdateVisibility(){
   bool need=NeedsScroll;
   if(Visible!=need)Visible=need;
  }

  RectangleF ThumbRect(){
   float k=K,pad=2*k,trackW=6*k,x=(Width-trackW)/2f,trackH=Math.Max(1f,Height-2*pad);
   if(!NeedsScroll)return new RectangleF(x,pad,trackW,trackH);
   float ratio,t;
   if(UsePixelScroll){
    ratio=Math.Clamp((float)pixelViewportH/Math.Max(1,pixelContentH),0f,1f);
    int maxPx=Math.Max(1,pixelContentH-pixelViewportH);
    t=Math.Clamp((float)pixelScrollY/maxPx,0f,1f);
   }else{
    ratio=Math.Clamp((float)visibleLines/totalLines,0f,1f);
    int maxFirst=Math.Max(1,totalLines-visibleLines);
    t=Math.Clamp((float)firstLine/maxFirst,0f,1f);
   }
   float thumbH=Math.Max(20*k,Math.Min(trackH,trackH*ratio));
   float y=pad+(trackH-thumbH)*t;
   return new RectangleF(x,y,trackW,thumbH);
  }

  internal void ScrollByWheel(int delta){
   if(target==null||!target.IsHandleCreated||!NeedsScroll||delta==0)return;
   if(UsePixelScroll){
    int sign=Math.Sign(delta);
    if(lastWheelSign!=0&&lastWheelSign!=sign)wheelRemainderPx=0;
    lastWheelSign=sign;
    int maxPx=Math.Max(0,pixelContentH-pixelViewportH);
    if(maxPx<=0){wheelRemainderPx=0;return;}
    double stepPerNotch=Math.Max(8.0,WheelPixelsPerNotch*K);
    double move=-(delta/120.0)*stepPerNotch+wheelRemainderPx;
    int whole=(int)Math.Truncate(move);
    wheelRemainderPx=move-whole;
    if(whole==0)return;
    int cur=GetRichScrollY();
    int next=Math.Clamp(cur+whole,0,maxPx);
    if(next==cur){wheelRemainderPx=0;return;}
    SetRichScrollY(next);
    SyncFromTarget();
    return;
   }
   int lines=-(delta/120)*3;
   if(lines==0)lines=delta>0?-1:1;
   SendMessage(target.Handle,EM_LINESCROLL,IntPtr.Zero,(IntPtr)lines);
   SyncFromTarget();
  }

  void ScrollToFirstLine(int wantFirst){
   if(target==null||!target.IsHandleCreated)return;
   int maxFirst=Math.Max(0,totalLines-visibleLines);
   wantFirst=Math.Clamp(wantFirst,0,maxFirst);
   int cur=(int)SendMessage(target.Handle,EM_GETFIRSTVISIBLELINE,IntPtr.Zero,IntPtr.Zero);
   int delta=wantFirst-cur;
   if(delta!=0)SendMessage(target.Handle,EM_LINESCROLL,IntPtr.Zero,(IntPtr)delta);
   SyncFromTarget();
  }

  protected override void OnMouseMove(MouseEventArgs e){
   base.OnMouseMove(e);
   if(dragging){
    float k=K,pad=2*k,trackH=Math.Max(1f,Height-2*pad);
    var thumb=ThumbRect();
    float travel=Math.Max(1f,trackH-thumb.Height);
    float t=Math.Clamp((e.Y-dragOffsetY-pad)/travel,0f,1f);
    if(UsePixelScroll){
     wheelRemainderPx=0;
     int maxPx=Math.Max(0,pixelContentH-pixelViewportH);
     SetRichScrollY((int)Math.Round(t*maxPx));
     SyncFromTarget();
    }else{
     int maxFirst=Math.Max(0,totalLines-visibleLines);
     ScrollToFirstLine((int)Math.Round(t*maxFirst));
    }
    return;
   }
   bool hot=ThumbRect().Contains(e.Location);
   if(hot!=hoverThumb){hoverThumb=hot;Invalidate();}
  }
  protected override void OnMouseLeave(EventArgs e){base.OnMouseLeave(e);if(!dragging&&hoverThumb){hoverThumb=false;Invalidate();}}
  protected override void OnMouseDown(MouseEventArgs e){
   base.OnMouseDown(e);
   if(e.Button!=MouseButtons.Left||!NeedsScroll)return;
   var thumb=ThumbRect();
   if(e.Y>=thumb.Top&&e.Y<=thumb.Bottom){
    dragging=true;dragOffsetY=(int)(e.Y-thumb.Top);Capture=true;Invalidate();
   }else if(UsePixelScroll){
    wheelRemainderPx=0;
    int maxPx=Math.Max(0,pixelContentH-pixelViewportH);
    int pagePx=Math.Max(20,pixelViewportH-(int)Math.Round(24*K));
    SetRichScrollY(Math.Clamp(pixelScrollY+(e.Y<thumb.Top?-pagePx:pagePx),0,maxPx));
    SyncFromTarget();
   }else{
    int step=Math.Max(1,visibleLines-1);
    ScrollToFirstLine(e.Y<thumb.Top?firstLine-step:firstLine+step);
   }
  }
  protected override void OnMouseUp(MouseEventArgs e){base.OnMouseUp(e);if(dragging){dragging=false;Capture=false;Invalidate();}}
  protected override void OnMouseWheel(MouseEventArgs e){base.OnMouseWheel(e);ScrollByWheel(e.Delta);}

  protected override void OnPaint(PaintEventArgs e){
   if(!NeedsScroll||Width<=0||Height<=0)return;
   var g=e.Graphics;g.SmoothingMode=SmoothingMode.AntiAlias;float k=K;
   float pad=2*k,trackW=6*k,x=(Width-trackW)/2f;
   using(var tp=Theme.Round(new RectangleF(x,pad,trackW,Math.Max(1,Height-2*pad)),trackW/2f))
   using(var tb=new SolidBrush(Theme.Mix(Theme.Bg,Theme.Divider,.5f)))g.FillPath(tb,tp);
   var thumb=ThumbRect();
   Color thumbColor=dragging?Theme.Accent:hoverThumb?Theme.Muted:Theme.BorderStrong;
   using(var p=Theme.Round(thumb,thumb.Width/2f))using(var b=new SolidBrush(thumbColor))g.FillPath(b,p);
  }

  sealed class TextBoxWatcher:NativeWindow{
   readonly DarkVScrollBar owner;readonly TextBoxBase box;bool detached;
   public TextBoxWatcher(DarkVScrollBar owner,TextBoxBase box){
    this.owner=owner;this.box=box;
    if(box.IsHandleCreated)AssignHandle(box.Handle);
    box.HandleCreated+=OnHandleCreated;
    box.HandleDestroyed+=OnHandleDestroyed;
   }
   public void Detach(){
    if(detached)return;
    detached=true;
    box.HandleCreated-=OnHandleCreated;
    box.HandleDestroyed-=OnHandleDestroyed;
    ReleaseHandle();
   }
   void OnHandleCreated(object s,EventArgs e){if(!detached&&!box.IsDisposed)AssignHandle(box.Handle);}
   void OnHandleDestroyed(object s,EventArgs e){ReleaseHandle();}
   protected override void WndProc(ref Message m){
    if(detached){base.WndProc(ref m);return;}
    if(m.Msg==WM_MOUSEWHEEL&&owner.NeedsScroll){
     int delta=(short)((m.WParam.ToInt64()>>16)&0xFFFF);
     owner.ScrollByWheel(delta);
     return;
    }
    base.WndProc(ref m);
    if(m.Msg==WM_VSCROLL||m.Msg==EM_LINESCROLL||m.Msg==WM_KEYDOWN||m.Msg==EM_REPLACESEL||m.Msg==WM_SETFONT||m.Msg==EM_SETSCROLLPOS){
     owner.SyncFromTarget();
    }
   }
  }
 }

 // Host panel wrapping a Borderless TextBox (ScrollBars.None) + thin DarkVScrollBar on the right.
 internal sealed class DarkScrollTextBox:Panel{
  public readonly TextBox Box=new TextBox{Multiline=true,ReadOnly=true,WordWrap=true,BorderStyle=BorderStyle.None,ScrollBars=ScrollBars.None};
  public readonly DarkVScrollBar ScrollBar=new DarkVScrollBar();
  public DarkScrollTextBox(){
   SetStyle(ControlStyles.OptimizedDoubleBuffer|ControlStyles.ResizeRedraw,true);
   BackColor=Theme.Field;ForeColor=Theme.LogText;
   Box.BackColor=Theme.Field;Box.ForeColor=Theme.LogText;
   Controls.Add(Box);
   Controls.Add(ScrollBar);
   ScrollBar.Bind(Box);
   ScrollBar.VisibleChanged+=(_,__)=>LayoutChildren();
   Box.HandleCreated+=(_,__)=>ScrollBar.SyncFromTarget();
   LayoutChildren();
  }
  public override Color BackColor{get=>base.BackColor;set{base.BackColor=value;if(Box!=null)Box.BackColor=value;}}
  public override Color ForeColor{get=>base.ForeColor;set{base.ForeColor=value;if(Box!=null)Box.ForeColor=value;}}
  public override Font Font{get=>base.Font;set{base.Font=value;if(Box!=null)Box.Font=value;}}
  [Browsable(false),DesignerSerializationVisibility(DesignerSerializationVisibility.Hidden)]public override string Text{get=>Box.Text;set{Box.Text=value;ScrollBar.SyncFromTarget();}}
  public int TextLength=>Box.TextLength;
  [Browsable(false),DesignerSerializationVisibility(DesignerSerializationVisibility.Hidden)]public bool ReadOnly{get=>Box.ReadOnly;set=>Box.ReadOnly=value;}
  [Browsable(false),DesignerSerializationVisibility(DesignerSerializationVisibility.Hidden)]public bool WordWrap{get=>Box.WordWrap;set{Box.WordWrap=value;ScrollBar.SyncFromTarget();}}
  [Browsable(false),DesignerSerializationVisibility(DesignerSerializationVisibility.Hidden)]public int SelectionStart{get=>Box.SelectionStart;set=>Box.SelectionStart=value;}
  [Browsable(false),DesignerSerializationVisibility(DesignerSerializationVisibility.Hidden)]public int SelectionLength{get=>Box.SelectionLength;set=>Box.SelectionLength=value;}
  public void AppendText(string text){Box.AppendText(text);ScrollBar.SyncFromTarget();}
  public void Clear(){Box.Clear();ScrollBar.SyncFromTarget();}
  public void ScrollToCaret(){Box.ScrollToCaret();ScrollBar.SyncFromTarget();}
  protected override void OnSizeChanged(EventArgs e){base.OnSizeChanged(e);LayoutChildren();}
  void LayoutChildren(){
   if(Box==null||ScrollBar==null)return;
   float k=Theme.ScaleOf(this);
   int sbW=ScrollBar.Visible?(int)Math.Round(10*k):0;
   int gap=ScrollBar.Visible?(int)Math.Round(4*k):0;
   Box.SetBounds(0,0,Math.Max(1,Width-sbW-gap),Math.Max(1,Height));
   ScrollBar.SetBounds(Math.Max(0,Width-sbW),0,Math.Max(1,sbW),Math.Max(1,Height));
  }
 }

 internal sealed class DarkCheckBox:Surface{
  bool on;readonly Anim checkA,hoverA,downA;
  [Browsable(false),DesignerSerializationVisibility(DesignerSerializationVisibility.Hidden)]public bool Checked{get=>on;set{if(on!=value){on=value;checkA.To(on?1f:0f);AccessibilityNotifyClients(AccessibleEvents.StateChange,-1);CheckedChanged?.Invoke(this,EventArgs.Empty);}}}
  public event EventHandler CheckedChanged;
  protected override AccessibleObject CreateAccessibilityInstance()=>new CheckAccessible(this);
  sealed class CheckAccessible:ControlAccessibleObject{
   readonly DarkCheckBox owner;public CheckAccessible(DarkCheckBox c):base(c){owner=c;}
   public override AccessibleStates State=>base.State|(owner.Checked?AccessibleStates.Checked:AccessibleStates.None);
   public override string DefaultAction=>L.En?"Toggle":"Переключить";
   public override void DoDefaultAction(){if(owner.Enabled)owner.Checked=!owner.Checked;}
  }
  public DarkCheckBox(){AccessibleRole=AccessibleRole.CheckButton;Cursor=Cursors.Hand;Font=Theme.FontBody();Height=28;checkA=new Anim(this,0f,140);hoverA=new Anim(this,0f,Theme.HoverMs);downA=new Anim(this,0f,Theme.PressMs);}
  protected override void OnMouseEnter(EventArgs e){if(Enabled)hoverA.To(1f);base.OnMouseEnter(e);}
  protected override void OnMouseLeave(EventArgs e){hoverA.To(0f);downA.To(0f);base.OnMouseLeave(e);}
  protected override void OnMouseDown(MouseEventArgs e){if(Enabled&&e.Button==MouseButtons.Left)downA.To(1f);base.OnMouseDown(e);}
  protected override void OnMouseUp(MouseEventArgs e){downA.To(0f);base.OnMouseUp(e);}
  protected override void OnClick(EventArgs e){if(Enabled)Checked=!Checked;base.OnClick(e);}
  protected override void OnEnabledChanged(EventArgs e){if(!Enabled){hoverA.To(0f,true);downA.To(0f,true);}Cursor=Enabled?Cursors.Hand:Cursors.Default;Invalidate();base.OnEnabledChanged(e);}
  protected override void OnTextChanged(EventArgs e){AccessibleName=Text;Invalidate();base.OnTextChanged(e);}
  protected override bool IsInputKey(Keys k)=>k==Keys.Space||base.IsInputKey(k);
  protected override void OnKeyUp(KeyEventArgs e){if(e.KeyCode==Keys.Space&&Enabled)Checked=!Checked;base.OnKeyUp(e);}
  protected override void OnPaint(PaintEventArgs e){
   var g=e.Graphics;g.SmoothingMode=SmoothingMode.AntiAlias;float k=K,v=checkA.Value;
   float sz=16*k,x=2*k,y=(Height-sz)/2f;
   var boxRect=new RectangleF(x,y,sz,sz);
   Color boxFill=!Enabled?Theme.Disabled:Theme.Mix(Theme.Mix(Theme.Field,Theme.Raised,hoverA.Value*.5f),Theme.Accent,v);
   Color boxEdge=!Enabled?Theme.Line:Theme.Mix(Theme.Mix(Theme.ControlBorder,Theme.AccentHover,hoverA.Value),Theme.Accent,v);
   using(var p=Theme.Round(boxRect,4*k)){
    using(var b=new SolidBrush(boxFill))g.FillPath(b,p);
    using(var pen=new Pen(boxEdge,1.25f*k))g.DrawPath(pen,p);
   }
   if(v>0.05f){
    Color tickInk=Enabled?Color.FromArgb((int)(255*v),Theme.ActionOn):Theme.MutedDim;
    using(var pen=new Pen(tickInk,1.8f*k){StartCap=LineCap.Round,EndCap=LineCap.Round,LineJoin=LineJoin.Round}){
     g.DrawLines(pen,new[]{new PointF(x+sz*.24f,y+sz*.52f),new PointF(x+sz*.44f,y+sz*.72f),new PointF(x+sz*.78f,y+sz*.30f)});
    }
   }
   int tx=(int)Math.Round(x+sz+8*k);
   TextRenderer.DrawText(g,Text,Font,new Rectangle(tx,0,Math.Max(1,Width-tx),Height),Enabled?Theme.Text:Theme.Muted,TextFormatFlags.VerticalCenter|TextFormatFlags.SingleLine|TextFormatFlags.NoPadding|TextFormatFlags.EndEllipsis);
   if(ShowFocusCues)Theme.FocusRing(g,this,Theme.RadiusSm);
  }
 }

 internal sealed class DarkTextField:RoundPanel{
  public readonly TextBox Box=new TextBox{BorderStyle=BorderStyle.None,BackColor=Theme.Field,ForeColor=Theme.Text};
  readonly CuePainter cuePainter;
  string placeholder="";
  bool hovered;
  public DarkTextField(){
   Fill=Theme.Field;Border=Theme.Line;Radius=Theme.RadiusMd;Height=Theme.FieldHeight;
   Box.Font=Theme.FontBody();
   cuePainter=new CuePainter(this,Box);
   Box.FontChanged+=(_,__)=>LayoutBox();
   Box.GotFocus+=(_,__)=>{Border=Theme.Accent;Box.Invalidate();Invalidate();};
   Box.LostFocus+=(_,__)=>{Border=hovered?Theme.BorderStrong:Theme.Line;Box.Invalidate();Invalidate();};
   Box.TextChanged+=(_,__)=>Box.Invalidate();
   Box.MouseEnter+=(_,__)=>{hovered=true;if(!Box.Focused){Border=Theme.BorderStrong;Invalidate();}};
   Box.MouseLeave+=(_,__)=>{hovered=false;if(!Box.Focused){Border=Theme.Line;Invalidate();}};
   MouseDown+=(_,__)=>Box.Focus();
   Box.HandleCreated+=(_,__)=>Theme.AttachDarkEditMenu(Box,Box.ReadOnly);
   Controls.Add(Box);
   LayoutBox();
  }
  protected override void Dispose(bool disposing){if(disposing)cuePainter.Detach();base.Dispose(disposing);}
  [Browsable(false),DesignerSerializationVisibility(DesignerSerializationVisibility.Hidden)]public override string Text{get=>Box.Text;set{Box.Text=value??"";Box.Invalidate();}}
  [Browsable(false),DesignerSerializationVisibility(DesignerSerializationVisibility.Hidden)]public string Placeholder{get=>placeholder;set{placeholder=value??"";Box.Invalidate();}}
  [Browsable(false),DesignerSerializationVisibility(DesignerSerializationVisibility.Hidden)]public bool ReadOnly{get=>Box.ReadOnly;set{Box.ReadOnly=value;if(Box.IsHandleCreated)Theme.AttachDarkEditMenu(Box,value);}}
  protected override void OnSizeChanged(EventArgs e){base.OnSizeChanged(e);LayoutBox();}
  void LayoutBox(){
   if(Box==null)return;
   float k=Theme.ScaleOf(this);
   int padX=(int)Math.Round(10*k);
   int h=Box.PreferredHeight;
   Box.SetBounds(padX,Math.Max(1,(Height-h)/2),Math.Max(1,Width-2*padX),h);
  }
  // Paint once, including DrawToBitmap. A second native placeholder overlaps this cue.
  sealed class CuePainter:NativeWindow{
   const int WM_PAINT=0x000F,WM_PRINTCLIENT=0x0318;
   readonly DarkTextField owner;readonly TextBox box;bool detached;
   public CuePainter(DarkTextField owner,TextBox box){
    this.owner=owner;this.box=box;
    if(box.IsHandleCreated)AssignHandle(box.Handle);
    box.HandleCreated+=OnCreated;box.HandleDestroyed+=OnDestroyed;
   }
   public void Detach(){
    if(detached)return;detached=true;
    box.HandleCreated-=OnCreated;box.HandleDestroyed-=OnDestroyed;
    ReleaseHandle();
   }
   void OnCreated(object s,EventArgs e){if(!detached&&!box.IsDisposed)AssignHandle(box.Handle);}
   void OnDestroyed(object s,EventArgs e){ReleaseHandle();}
   protected override void WndProc(ref Message m){
    base.WndProc(ref m);
    if(detached||box.IsDisposed)return;
    if((m.Msg==WM_PAINT||m.Msg==WM_PRINTCLIENT)&&string.IsNullOrEmpty(box.Text)&&!box.Focused&&!string.IsNullOrEmpty(owner.placeholder)){
     try{
      if(m.Msg==WM_PRINTCLIENT&&m.WParam!=IntPtr.Zero){
       using var g=Graphics.FromHdc(m.WParam);
       TextRenderer.DrawText(g,owner.placeholder,box.Font,box.ClientRectangle,Theme.MutedDim,TextFormatFlags.VerticalCenter|TextFormatFlags.SingleLine|TextFormatFlags.NoPadding|TextFormatFlags.EndEllipsis);
      }else{
       using var g=Graphics.FromHwnd(box.Handle);
       TextRenderer.DrawText(g,owner.placeholder,box.Font,box.ClientRectangle,Theme.MutedDim,TextFormatFlags.VerticalCenter|TextFormatFlags.SingleLine|TextFormatFlags.NoPadding|TextFormatFlags.EndEllipsis);
      }
     }catch{}
    }
   }
  }
 }

 internal sealed class DarkListBox:Surface{
  readonly List<string> items=new List<string>();
  int selected=-1,hover=-1,scrollPx;
  public event EventHandler SelectedIndexChanged;
  public DarkListBox(){AccessibleRole=AccessibleRole.List;TabStop=true;Cursor=Cursors.Hand;Font=Theme.FontBody();}
  [Browsable(false),DesignerSerializationVisibility(DesignerSerializationVisibility.Hidden)]public int ItemHeight{get;set;}=30;
  [Browsable(false),DesignerSerializationVisibility(DesignerSerializationVisibility.Hidden)]public string EmptyText{get;set;}="";
  [Browsable(false),DesignerSerializationVisibility(DesignerSerializationVisibility.Hidden)]public int SelectedIndex{
   get=>selected;
   set{
    if(value<-1||value>=items.Count)value=-1;
    if(selected!=value){
     selected=value;
     EnsureVisible(selected);
     Invalidate();
     SelectedIndexChanged?.Invoke(this,EventArgs.Empty);
     if(selected==value){
      if(selected>=0){
       AccessibilityNotifyClients(AccessibleEvents.Selection,selected);
       if(Focused)AccessibilityNotifyClients(AccessibleEvents.Focus,selected);
      }else AccessibilityNotifyClients(AccessibleEvents.SelectionRemove,-1);
      AccessibilityNotifyClients(AccessibleEvents.ValueChange,-1);
     }
    }
   }
  }
  public void SetItems(System.Collections.Generic.IEnumerable<string> values){
   items.Clear();if(values!=null)items.AddRange(values);
   if(selected>=items.Count)selected=items.Count-1;
   hover=-1;ClampScroll();EnsureVisible(selected);Invalidate();
   AccessibilityNotifyClients(AccessibleEvents.Reorder,-1);
   AccessibilityNotifyClients(AccessibleEvents.ValueChange,-1);
  }
  public string SelectedItem=>selected>=0&&selected<items.Count?items[selected]:null;
  int RowHeightPx=>Math.Max(1,(int)Math.Round(ItemHeight*K));
  int PadPx=>(int)Math.Round(4*K);
  int ViewportH=>Math.Max(1,Height-2*PadPx);
  int MaxScrollPx=>Math.Max(0,items.Count*RowHeightPx-ViewportH);
  bool IsItemVisible(int index){
   if(index<0||index>=items.Count)return false;
   int pad=PadPx,rowH=RowHeightPx,y=pad+index*rowH-scrollPx;
   return y+rowH>pad&&y<Height-pad;
  }
  Rectangle ItemBoundsClient(int index){
   if(index<0||index>=items.Count)return Rectangle.Empty;
   int pad=PadPx,rowH=RowHeightPx,sbW=MaxScrollPx>0?(int)Math.Round(7*K):0;
   return new Rectangle(pad,pad+index*rowH-scrollPx,Math.Max(1,Width-2*pad-sbW),rowH);
  }
  protected override AccessibleObject CreateAccessibilityInstance()=>new ListAccessible(this);
  sealed class ListAccessible:ControlAccessibleObject{
   readonly DarkListBox owner;public ListAccessible(DarkListBox o):base(o){owner=o;}
   public override AccessibleRole Role=>AccessibleRole.List;
   public override string Value{get=>owner.SelectedItem??(owner.items.Count==0?owner.EmptyText:"");set{}}
   public override int GetChildCount()=>owner.items.Count;
   public override AccessibleObject GetChild(int index)=>index>=0&&index<owner.items.Count?new ItemAccessible(owner,index):null;
   public override AccessibleObject GetSelected()=>owner.selected>=0&&owner.selected<owner.items.Count?GetChild(owner.selected):null;
   public override AccessibleObject GetFocused()=>owner.Focused?GetSelected():null;
  }
  sealed class ItemAccessible:AccessibleObject{
   readonly DarkListBox owner;readonly int index;public ItemAccessible(DarkListBox o,int i){owner=o;index=i;}
   public override string Name{get=>index>=0&&index<owner.items.Count?owner.items[index]:"";set{}}
   public override AccessibleRole Role=>AccessibleRole.ListItem;
   public override AccessibleObject Parent=>owner.AccessibilityObject;
   public override AccessibleStates State=>AccessibleStates.Selectable|AccessibleStates.Focusable|(owner.Enabled?AccessibleStates.None:AccessibleStates.Unavailable)|(owner.selected==index?AccessibleStates.Selected|(owner.Focused?AccessibleStates.Focused:AccessibleStates.None):AccessibleStates.None)|(owner.IsItemVisible(index)?AccessibleStates.None:AccessibleStates.Offscreen);
   public override Rectangle Bounds=>owner.IsHandleCreated?owner.RectangleToScreen(owner.ItemBoundsClient(index)):Rectangle.Empty;
   public override string DefaultAction=>L.En?"Select":"Выбрать";
   public override void Select(AccessibleSelection flags){
    if(!owner.Enabled||index<0||index>=owner.items.Count)return;
    if((flags&AccessibleSelection.TakeFocus)!=0||(flags&AccessibleSelection.TakeSelection)!=0)owner.Focus();
    if((flags&AccessibleSelection.RemoveSelection)!=0&&owner.selected==index)owner.SelectedIndex=-1;
    else if((flags&AccessibleSelection.TakeSelection)!=0||(flags&AccessibleSelection.AddSelection)!=0||flags==AccessibleSelection.None)owner.SelectedIndex=index;
   }
   public override void DoDefaultAction()=>Select(AccessibleSelection.TakeSelection);
  }
  protected override void OnGotFocus(EventArgs e){base.OnGotFocus(e);if(selected>=0&&selected<items.Count)AccessibilityNotifyClients(AccessibleEvents.Focus,selected);}
  void ClampScroll(){scrollPx=Math.Clamp(scrollPx,0,MaxScrollPx);}
  void EnsureVisible(int idx){
   if(idx<0||idx>=items.Count)return;
   int rowH=RowHeightPx,top=idx*rowH,bot=top+rowH;
   if(top<scrollPx)scrollPx=top;
   else if(bot>scrollPx+ViewportH)scrollPx=bot-ViewportH;
   ClampScroll();
  }
  int IndexAt(int y){
   int pad=PadPx;
   if(y<pad||y>=Height-pad)return -1;
   int idx=(y-pad+scrollPx)/RowHeightPx;
   return idx>=0&&idx<items.Count?idx:-1;
  }
  protected override void OnResize(EventArgs e){base.OnResize(e);ClampScroll();Invalidate();}
  protected override void OnMouseWheel(MouseEventArgs e){
   base.OnMouseWheel(e);
   int max=MaxScrollPx;if(max<=0)return;
   int step=Math.Max(RowHeightPx,(int)Math.Round(RowHeightPx*1.5));
   int delta=e.Delta>0?-step:step;
   int next=Math.Clamp(scrollPx+delta,0,max);
   if(next!=scrollPx){scrollPx=next;hover=IndexAt(PointToClient(Cursor.Position).Y);Invalidate();}
  }
  protected override void OnMouseMove(MouseEventArgs e){base.OnMouseMove(e);int next=IndexAt(e.Y);if(hover!=next){hover=next;Invalidate();}}
  protected override void OnMouseLeave(EventArgs e){base.OnMouseLeave(e);if(hover!=-1){hover=-1;Invalidate();}}
  protected override void OnMouseDown(MouseEventArgs e){base.OnMouseDown(e);if(!Enabled)return;Focus();if(e.Button==MouseButtons.Left){int idx=IndexAt(e.Y);if(idx>=0)SelectedIndex=idx;}}
  protected override bool IsInputKey(Keys k)=>k==Keys.Up||k==Keys.Down||k==Keys.Home||k==Keys.End||k==Keys.PageUp||k==Keys.PageDown||k==Keys.Space||base.IsInputKey(k);
  protected override void OnKeyDown(KeyEventArgs e){
   if(!Enabled||items.Count==0){base.OnKeyDown(e);return;}
   int pageStep=Math.Max(1,ViewportH/RowHeightPx);
   if(e.KeyCode==Keys.Down){SelectedIndex=Math.Min(items.Count-1,selected+1);e.Handled=true;}
   else if(e.KeyCode==Keys.Up){SelectedIndex=Math.Max(0,selected<=0?0:selected-1);e.Handled=true;}
   else if(e.KeyCode==Keys.PageDown){SelectedIndex=Math.Min(items.Count-1,Math.Max(0,selected)+pageStep);e.Handled=true;}
   else if(e.KeyCode==Keys.PageUp){SelectedIndex=Math.Max(0,selected-pageStep);e.Handled=true;}
   else if(e.KeyCode==Keys.Home){SelectedIndex=0;e.Handled=true;}
   else if(e.KeyCode==Keys.End){SelectedIndex=items.Count-1;e.Handled=true;}
   else if(e.KeyCode==Keys.Space){if(selected<0)SelectedIndex=0;e.Handled=true;e.SuppressKeyPress=true;}
   base.OnKeyDown(e);
  }
  protected override void OnPaint(PaintEventArgs e){
   var g=e.Graphics;g.SmoothingMode=SmoothingMode.AntiAlias;float k=K;
   ClampScroll();
   var outer=new RectangleF(0,0,Math.Max(1,Width-1),Math.Max(1,Height-1));
   using(var p=Theme.Round(outer,Theme.RadiusMd*k)){
    using(var b=new SolidBrush(Theme.Field))g.FillPath(b,p);
    using(var pen=new Pen(Theme.Line,1f))g.DrawPath(pen,p);
   }
   int pad=PadPx,rowH=RowHeightPx;
   if(items.Count==0&&!string.IsNullOrEmpty(EmptyText)){
    var emptyRect=new Rectangle(pad,pad,Math.Max(1,Width-2*pad),Math.Max(1,Height-2*pad));
    TextRenderer.DrawText(g,EmptyText,Font,emptyRect,Theme.MutedDim,TextFormatFlags.HorizontalCenter|TextFormatFlags.VerticalCenter|TextFormatFlags.WordBreak|TextFormatFlags.NoPadding);
   }
   int maxScroll=MaxScrollPx;
   int sbW=maxScroll>0?(int)Math.Round(7*k):0;
   int rowW=Math.Max(1,Width-2*pad-sbW);
   var clipRect=new Rectangle(pad,pad,Math.Max(1,Width-2*pad),Math.Max(1,Height-2*pad));
   var saved=g.Save();g.SetClip(clipRect,CombineMode.Intersect);
   int firstIdx=Math.Max(0,scrollPx/rowH);
   for(int i=firstIdx;i<items.Count;i++){
    int y=pad+i*rowH-scrollPx;
    if(y>=Height-pad)break;
    var rowRect=new RectangleF(pad,y,rowW,rowH);
    if(i==selected){
     using(var rp=Theme.Round(rowRect,Theme.RadiusSm*k))using(var rb=new SolidBrush(Theme.NavSel))g.FillPath(rb,rp);
     using(var bar=new SolidBrush(Theme.Accent))g.FillRectangle(bar,rowRect.X+2*k,rowRect.Y+5*k,2.5f*k,Math.Max(2f,rowRect.Height-10*k));
    }else if(i==hover){
     using(var rp=Theme.Round(rowRect,Theme.RadiusSm*k))using(var rb=new SolidBrush(Theme.RowHover))g.FillPath(rb,rp);
    }
    var textRect=new Rectangle((int)Math.Round(rowRect.X+10*k),(int)rowRect.Y,Math.Max(1,(int)Math.Round(rowRect.Width-16*k)),(int)rowRect.Height);
    TextRenderer.DrawText(g,items[i],Font,textRect,i==selected?Theme.Text:Theme.TextSub,TextFormatFlags.VerticalCenter|TextFormatFlags.SingleLine|TextFormatFlags.NoPadding|TextFormatFlags.EndEllipsis);
   }
   g.Restore(saved);
   if(maxScroll>0){
    int trackH=Math.Max(1,Height-2*pad);
    int totalH=Math.Max(trackH,items.Count*rowH);
    int thumbH=Math.Max((int)Math.Round(18*k),(int)Math.Round(trackH*(double)trackH/totalH));
    int thumbY=pad+(int)Math.Round((trackH-thumbH)*(double)scrollPx/maxScroll);
    float thumbX=Width-pad-4*k;
    using var tp=Theme.Round(new RectangleF(thumbX,thumbY,3.5f*k,thumbH),2*k);
    using var tb=new SolidBrush(Theme.Line);
    g.FillPath(tb,tp);
   }
   if(ShowFocusCues)Theme.FocusRing(g,this,Theme.RadiusMd);
  }
 }

 internal sealed class ToastOverlay:RoundPanel{
  readonly Anim fadeA;
  System.Windows.Forms.Timer hideTimer;
  string message="";
  Color dotColor=Theme.Green;
  public ToastOverlay(){
   Fill=Theme.Raised;Border=Theme.BorderStrong;Radius=Theme.RadiusCtrl;TopSheen=Color.FromArgb(24,Color.White);
   Visible=false;Font=Theme.FontSupport(true);
   fadeA=new Anim(this,0f,150);
  }
  public void ShowToast(string text,Color? accent=null,int durationMs=2600){
   message=text??"";
   dotColor=accent??Theme.Green;
   if(hideTimer==null){hideTimer=new System.Windows.Forms.Timer();hideTimer.Tick+=(_,__)=>{hideTimer.Stop();HideToast();};}
   hideTimer.Stop();
   Visible=true;BringToFront();
   fadeA.To(1f,!Motion.Enabled);
   if(durationMs>0){hideTimer.Interval=durationMs;hideTimer.Start();}
   Invalidate();
  }
  public void HideToast(){
   hideTimer?.Stop();
   fadeA.To(0f,true);
   Visible=false;
  }
  protected override void Dispose(bool disposing){if(disposing){hideTimer?.Dispose();hideTimer=null;}base.Dispose(disposing);}
  protected override void OnPaint(PaintEventArgs e){
   base.OnPaint(e);
   var g=e.Graphics;g.SmoothingMode=SmoothingMode.AntiAlias;float k=Theme.ScaleOf(this);
   float d=7*k,dx=12*k,dy=(Height-d)/2f;
   using(var b=new SolidBrush(Color.FromArgb((int)(255*fadeA.Value),dotColor)))g.FillEllipse(b,dx,dy,d,d);
   int tx=(int)Math.Round(dx+d+8*k);
   Color ink=Color.FromArgb((int)(255*fadeA.Value),Theme.Text);
   TextRenderer.DrawText(g,message,Font,new Rectangle(tx,0,Math.Max(1,Width-tx-(int)Math.Round(10*k)),Height),ink,TextFormatFlags.VerticalCenter|TextFormatFlags.SingleLine|TextFormatFlags.NoPadding|TextFormatFlags.EndEllipsis);
  }
 }

 internal sealed class UpdateBanner:RoundPanel{
  sealed class RoundedBadgeLabel:Label{
   public RoundedBadgeLabel(){
    SetStyle(ControlStyles.UserPaint|ControlStyles.AllPaintingInWmPaint|ControlStyles.OptimizedDoubleBuffer|ControlStyles.SupportsTransparentBackColor|ControlStyles.ResizeRedraw,true);
    BackColor=Color.Transparent;
   }
   protected override void OnPaintBackground(PaintEventArgs e){
    if(Parent is RoundPanel){
     using var b=new SolidBrush(Theme.Card);
     e.Graphics.FillRectangle(b,ClientRectangle);
    }else base.OnPaintBackground(e);
   }
   protected override void OnPaint(PaintEventArgs e){
    var g=e.Graphics;g.SmoothingMode=SmoothingMode.AntiAlias;
    float k=Theme.ScaleOf(this);
    var rf=new RectangleF(0.5f,0.5f,Math.Max(1f,Width-1.5f),Math.Max(1f,Height-1.5f));
    float rad=Math.Min(rf.Height/2f,4.5f*k);
    using(var p=Theme.Round(rf,rad)){
     using(var b=new SolidBrush(Theme.StatusWarnBg))g.FillPath(b,p);
     using(var pen=new Pen(Theme.Mix(Theme.Divider,Theme.Amber,0.45f),1f))g.DrawPath(pen,p);
    }
    TextRenderer.DrawText(g,Text??"",Font,ClientRectangle,ForeColor,TextFormatFlags.HorizontalCenter|TextFormatFlags.VerticalCenter|TextFormatFlags.SingleLine|TextFormatFlags.NoPadding|TextFormatFlags.NoPrefix);
   }
  }
  readonly Label titleLbl,betaBadge;
  readonly PillButton installBtn,notesBtn,dismissBtn,cancelBtn;
  readonly BannerBar progressBar;
  readonly ToolTip tip;
  bool installing,isBeta;
  string version="",stageText="";

  public event EventHandler InstallClicked;
  public event EventHandler NotesClicked;
  public event EventHandler DismissClicked;
  public event EventHandler CancelClicked;

  public bool IsInstalling=>installing;
  public bool IsBeta=>isBeta;
  public string TargetVersion=>version;

  public UpdateBanner(){
   Fill=Theme.Card;GradientTop=Theme.CardTop;Border=Theme.SegmentRim;Radius=Theme.SurfaceRadius;
   Visible=false;
   tip=Theme.CreateToolTip(4000);
   betaBadge=new RoundedBadgeLabel{
    Text=L.En?"BETA":"БЕТА",
    UseMnemonic=false,
    Font=Theme.F(7f,true),
    ForeColor=Theme.Amber,
    TextAlign=ContentAlignment.MiddleCenter,
    Visible=false
   };
   titleLbl=new Label{
    Text="",
    UseMnemonic=false,
    AutoEllipsis=true,
    Font=Theme.FontSupport(true),
    ForeColor=Theme.Text,
    BackColor=Color.Transparent,
    TextAlign=ContentAlignment.MiddleLeft
   };
   installBtn=new PillButton{
    Text=L.T("Обновить"),
    Icon=IconKind.Download,
    Fill=Theme.GreenSolid,
    ForeColor=Theme.ActionOn,
    Font=Theme.FontSecondary(true)
   };
   installBtn.Click+=(_,__)=>InstallClicked?.Invoke(this,EventArgs.Empty);
   notesBtn=new PillButton{
    Text=L.T("Что нового"),
    Fill=Theme.Raised,
    ForeColor=Theme.Text,
    Font=Theme.FontSecondary(true)
   };
   notesBtn.Click+=(_,__)=>NotesClicked?.Invoke(this,EventArgs.Empty);
   dismissBtn=new PillButton{
    Text="",
    Icon=IconKind.Close,
    Fill=Theme.Raised,
    ForeColor=Theme.Muted,
    Font=Theme.FontMeta(true),
    AccessibleName=L.T("Скрыть уведомление об обновлении")
   };
   dismissBtn.Click+=(_,__)=>DismissClicked?.Invoke(this,EventArgs.Empty);
   tip.SetToolTip(dismissBtn,L.T("Скрыть уведомление об обновлении"));
   cancelBtn=new PillButton{
    Text=L.T("Отмена"),
    Fill=Theme.Raised,
    ForeColor=Theme.Text,
    Font=Theme.FontMeta(true),
    Visible=false
   };
   cancelBtn.Click+=(_,__)=>CancelClicked?.Invoke(this,EventArgs.Empty);
   progressBar=new BannerBar{Visible=false};

   Controls.Add(betaBadge);
   Controls.Add(titleLbl);
   Controls.Add(installBtn);
   Controls.Add(notesBtn);
   Controls.Add(dismissBtn);
   Controls.Add(cancelBtn);
   Controls.Add(progressBar);
  }

  public void SetAvailable(string latestVersion,bool beta,bool installEnabled){
   installing=false;
   version=latestVersion??"";
   isBeta=beta;
   stageText="";
   Border=beta?Theme.Mix(Theme.Divider,Theme.Amber,0.55f):Theme.SegmentRim;
   betaBadge.Text=L.En?"BETA":"БЕТА";
   betaBadge.Visible=beta;
   titleLbl.Text=L.F("Доступна версия {0}",version);
   installBtn.Text=L.T("Обновить");
   installBtn.Enabled=installEnabled;
   installBtn.Visible=true;
   notesBtn.Text=L.T("Что нового");
   notesBtn.Visible=true;
   dismissBtn.AccessibleName=L.T("Скрыть уведомление об обновлении");
   tip.SetToolTip(dismissBtn,L.T("Скрыть уведомление об обновлении"));
   dismissBtn.Visible=true;
   cancelBtn.Visible=false;
   progressBar.Visible=false;
   progressBar.Reset();
   LayoutChildren();
   Invalidate();
  }

  public void SetInstalling(string stage,float progress){
   installing=true;
   stageText=string.IsNullOrWhiteSpace(stage)?L.T("Скачивание обновления…"):stage;
   Border=Theme.SegmentRim;
   betaBadge.Visible=false;
   titleLbl.Text=stageText;
   installBtn.Visible=false;
   notesBtn.Visible=false;
   dismissBtn.Visible=false;
   cancelBtn.Text=L.T("Отмена");
   cancelBtn.Visible=true;
   progressBar.Visible=true;
   progressBar.Progress=progress;
   LayoutChildren();
   Invalidate();
  }

  public void Relabel(){
   if(installing){
    titleLbl.Text=string.IsNullOrWhiteSpace(stageText)?L.T("Скачивание обновления…"):stageText;
    cancelBtn.Text=L.T("Отмена");
   }else{
    betaBadge.Text=L.En?"BETA":"БЕТА";
    titleLbl.Text=L.F("Доступна версия {0}",version);
    installBtn.Text=L.T("Обновить");
    notesBtn.Text=L.T("Что нового");
    dismissBtn.AccessibleName=L.T("Скрыть уведомление об обновлении");
    tip.SetToolTip(dismissBtn,L.T("Скрыть уведомление об обновлении"));
   }
   LayoutChildren();
   Invalidate();
  }

  public int PreferredHeight(float scale){
   int R(int v)=>(int)Math.Round(v*scale);
   int padY=R(8),gap=R(6);
   int row1H=Math.Max(R(22),Math.Max(titleLbl.Font.Height+R(4),betaBadge.Font.Height+R(4)));
   int row2H=Math.Max(R(26),installBtn.Font.Height+R(10));
   return padY+row1H+gap+row2H+padY;
  }

  protected override void OnSizeChanged(EventArgs e){base.OnSizeChanged(e);LayoutChildren();}
  protected override void OnDpiChangedAfterParent(EventArgs e){base.OnDpiChangedAfterParent(e);LayoutChildren();}
  protected override void Dispose(bool disposing){if(disposing)tip?.Dispose();base.Dispose(disposing);}

  internal void LayoutChildren(){
   if(titleLbl==null||Width<=0||Height<=0)return;
   float k=Theme.ScaleOf(this);
   int R(int v)=>(int)Math.Round(v*k);
   int padX=R(12),padY=R(8),gap=R(6),w=Math.Max(1,Width-2*padX);
   int row1H=Math.Max(R(22),Math.Max(titleLbl.Font.Height+R(4),betaBadge.Font.Height+R(4)));
   int row2H=Math.Max(R(26),Math.Min(Height-padY*2-row1H-gap,Math.Max(R(26),installBtn.Font.Height+R(10))));
   if(row2H<R(20))row2H=Math.Max(R(20),Height-padY*2-row1H-gap);
   int y2=padY+row1H+gap;

   if(!installing){
    int closeSz=R(22);
    dismissBtn.SetBounds(Width-padX-closeSz,padY+Math.Max(0,(row1H-closeSz)/2),closeSz,closeSz);
    int leftX=padX;
    if(isBeta&&betaBadge.Visible){
     string badgeText=betaBadge.Text??"BETA";
     int bW=Math.Max(R(36),TextRenderer.MeasureText(badgeText,betaBadge.Font,Size.Empty,TextFormatFlags.SingleLine|TextFormatFlags.NoPadding).Width+R(12));
     int bH=Math.Max(R(17),betaBadge.Font.Height+R(3));
     betaBadge.SetBounds(leftX,padY+Math.Max(0,(row1H-bH)/2),bW,bH);
     leftX+=bW+R(6);
    }
    int titleW=Math.Max(1,dismissBtn.Left-R(6)-leftX);
    titleLbl.SetBounds(leftX,padY,titleW,row1H);
    int btnGap=R(8);
    int instW=Math.Max(R(86),installBtn.CompactWidth());
    int noteW=Math.Max(R(84),notesBtn.CompactWidth());
    if(instW+btnGap+noteW>w){
     int avail=Math.Max(2,w-btnGap);
     instW=Math.Min(instW,avail/2);
     noteW=Math.Max(1,avail-instW);
    }
    installBtn.SetBounds(padX,y2,instW,row2H);
    notesBtn.SetBounds(padX+instW+btnGap,y2,noteW,row2H);
   }else{
    int cancelW=Math.Min(w/2,Math.Max(R(66),cancelBtn.CompactWidth()));
    int cancelH=Math.Max(R(22),cancelBtn.Font.Height+R(4));
    cancelBtn.SetBounds(Width-padX-cancelW,padY+Math.Max(0,(row1H-cancelH)/2),cancelW,cancelH);
    int titleW=Math.Max(1,cancelBtn.Left-R(8)-padX);
    titleLbl.SetBounds(padX,padY,titleW,row1H);
    int barH=Math.Max(R(6),6);
    progressBar.SetBounds(padX,y2+Math.Max(0,(row2H-barH)/2),w,barH);
   }
  }

  sealed class BannerBar:Surface{
   readonly Anim valA;
   public BannerBar(){valA=new Anim(this,0f,140);}
   [Browsable(false),DesignerSerializationVisibility(DesignerSerializationVisibility.Hidden)]
   public float Progress{get=>valA.Target;set=>valA.To(Math.Clamp(value,0f,1f),!Motion.Enabled);}
   public void Reset()=>valA.To(0f,true);
   protected override void OnPaint(PaintEventArgs e){
    var g=e.Graphics;g.SmoothingMode=SmoothingMode.AntiAlias;
    float r=Height/2f;
    using(var tp=Theme.Round(new RectangleF(0,0,Math.Max(1,Width-1),Math.Max(1,Height-1)),r))
    using(var tb=new SolidBrush(Theme.TrackOff))g.FillPath(tb,tp);
    float fw=Math.Max(0f,(Width-1)*valA.Value);
    if(fw>1f){
     Color fill=valA.Value>=0.99f?Theme.Green:Theme.AccentHover;
     using(var fp=Theme.Round(new RectangleF(0,0,fw,Math.Max(1,Height-1)),r))
     using(var fb=new SolidBrush(fill))g.FillPath(fb,fp);
    }
   }
  }

#if TESTS
  internal PillButton InstallButtonForTest=>installBtn;
  internal PillButton NotesButtonForTest=>notesBtn;
  internal PillButton DismissButtonForTest=>dismissBtn;
  internal PillButton CancelButtonForTest=>cancelBtn;
  internal Label TitleLabelForTest=>titleLbl;
  internal Label BetaBadgeForTest=>betaBadge;
  internal Control ProgressBarForTest=>progressBar;
  internal System.Collections.Generic.List<string> LayoutProblemsForTest(){
   var bad=new System.Collections.Generic.List<string>();
   if(!Visible)return bad;
   var cr=ClientRectangle;
   void CheckBox(string name,Control c){
    if(c==null||!c.Visible)return;
    if(!cr.Contains(c.Bounds))bad.Add(name+" outside banner: "+c.Bounds+" in "+cr);
    if(c is PillButton pb&&!string.IsNullOrEmpty(pb.Text)){
     int need=pb.CompactWidth()-Math.Max(2,(int)Math.Round(6*Theme.ScaleOf(this)));
     if(pb.Width<need)bad.Add(name+" clipped ("+pb.Width+" < "+need+")");
    }
   }
   void CheckNoOverlap(string aName,Control a,string bName,Control b){
    if(a==null||b==null||!a.Visible||!b.Visible)return;
    if(a.Bounds.IntersectsWith(b.Bounds))bad.Add(aName+" overlaps "+bName);
   }
   CheckBox("betaBadge",betaBadge);
   CheckBox("titleLbl",titleLbl);
   CheckBox("installBtn",installBtn);
   CheckBox("notesBtn",notesBtn);
   CheckBox("dismissBtn",dismissBtn);
   CheckBox("cancelBtn",cancelBtn);
   CheckBox("progressBar",progressBar);
   CheckNoOverlap("betaBadge",betaBadge,"titleLbl",titleLbl);
   CheckNoOverlap("titleLbl",titleLbl,"dismissBtn",dismissBtn);
   CheckNoOverlap("titleLbl",titleLbl,"cancelBtn",cancelBtn);
   CheckNoOverlap("installBtn",installBtn,"notesBtn",notesBtn);
   CheckNoOverlap("titleLbl",titleLbl,"installBtn",installBtn);
   CheckNoOverlap("titleLbl",titleLbl,"progressBar",progressBar);
   return bad;
  }
#endif
 }
}
