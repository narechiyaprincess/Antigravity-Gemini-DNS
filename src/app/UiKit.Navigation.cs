using System;
using System.ComponentModel;
using System.Diagnostics;
using System.Drawing;
using System.Drawing.Drawing2D;
using System.Linq;
using System.Windows.Forms;

namespace AGDNS {

 internal sealed class NavBar:Surface{
  public const int InfoIndex=4;
  public static readonly IconKind[] TabIcons={IconKind.Power,IconKind.Stopwatch,IconKind.Wrench,IconKind.Sliders,IconKind.Info};
  public static readonly string[] Labels={"Мост","Замер","Патч","Настройки","Инфо"};
  public static int Count=>Labels.Length;
  int sel;public event EventHandler SelectedChanged;
  bool updateDot,pulseRunning,windowActive=true,tipShowingInfo;
  string updateTipText="";
  readonly ToolTip navTip=Theme.CreateToolTip(7000);
  long lastPulseTick;
  [Browsable(false),DesignerSerializationVisibility(DesignerSerializationVisibility.Hidden)]public bool UpdateAvailable{get=>updateDot;set{if(updateDot!=value){updateDot=value;if(sel==InfoIndex)AccessibleName=value?L.T("Инфо, есть обновление"):L.T(Labels[InfoIndex]);SyncPulse();Invalidate();}}}
  [Browsable(false),DesignerSerializationVisibility(DesignerSerializationVisibility.Hidden)]public string UpdateTooltipText{get=>updateTipText;set{string next=value??"";if(!string.Equals(updateTipText,next,StringComparison.Ordinal)){updateTipText=next;if(tipShowingInfo&&string.IsNullOrEmpty(next)){try{navTip.Hide(this);}catch{}tipShowingInfo=false;}}}}
  [Browsable(false),DesignerSerializationVisibility(DesignerSerializationVisibility.Hidden)]public int Selected{get=>sel;set{if(value>=0&&value<Count&&sel!=value){sel=value;selA.To(value);AccessibleName=(value==InfoIndex&&updateDot)?L.T("Инфо, есть обновление"):L.T(Labels[value]);SelectedChanged?.Invoke(this,EventArgs.Empty);}}}
  int hot=-1,pressed=-1;
  readonly Anim selA;readonly Anim[] hoverAs;
  readonly float[] hoverAlphaBuf=new float[Count];
  public NavBar(){
   Cursor=Cursors.Hand;AccessibleRole=AccessibleRole.PageTabList;AccessibleName=L.T(Labels[0]);
   selA=new Anim(this,0f,160);
   hoverAs=new Anim[Count];
   for(int i=0;i<Count;i++)hoverAs[i]=new Anim(this,0f,Theme.HoverMs);
   Motion.Changed+=OnMotionChanged;
  }
  protected override void Dispose(bool disposing){if(disposing){Motion.Changed-=OnMotionChanged;navTip.Dispose();}base.Dispose(disposing);}
  void OnMotionChanged(bool _)=>SyncPulse();
  internal void SetWindowActive(bool active){if(windowActive!=active){windowActive=active;SyncPulse();}}
  bool ShouldPulse=>updateDot&&Motion.Enabled&&Visible&&windowActive&&FindForm()?.Visible!=false&&FindForm()?.WindowState!=FormWindowState.Minimized;
  void SyncPulse(){
   if(ShouldPulse&&!pulseRunning){pulseRunning=true;lastPulseTick=0;Motion.Run(PulseStep);}
   else if(!ShouldPulse&&pulseRunning){pulseRunning=false;Invalidate(Pill(InfoIndex,Width,Height,K,Count));}
  }
  bool PulseStep(){
   if(IsDisposed||!ShouldPulse){pulseRunning=false;if(!IsDisposed)Invalidate(Pill(InfoIndex,Width,Height,K,Count));return false;}
   long now=Stopwatch.GetTimestamp();
   if(lastPulseTick==0||(now-lastPulseTick)*1000L>=50L*Stopwatch.Frequency){
    lastPulseTick=now;
    Invalidate(Pill(InfoIndex,Width,Height,K,Count));
   }
   return true;
  }
  protected override void OnVisibleChanged(EventArgs e){base.OnVisibleChanged(e);SyncPulse();}
  protected override void OnMouseMove(MouseEventArgs e){base.OnMouseMove(e);int next=CellAt(e.X,Width);if(hot!=next){if(hot>=0&&hot<Count)hoverAs[hot].To(0f);hot=next;if(hot>=0&&hot<Count)hoverAs[hot].To(1f);if(hot==InfoIndex&&updateDot&&!string.IsNullOrEmpty(updateTipText)){tipShowingInfo=true;navTip.SetToolTip(this,updateTipText);}else if(tipShowingInfo){tipShowingInfo=false;navTip.SetToolTip(this,null);}Invalidate();}}
  protected override void OnMouseLeave(EventArgs e){base.OnMouseLeave(e);if(hot>=0&&hot<Count)hoverAs[hot].To(0f);hot=-1;if(tipShowingInfo){tipShowingInfo=false;navTip.SetToolTip(this,null);}Invalidate();}
  protected override void OnMouseDown(MouseEventArgs e){base.OnMouseDown(e);if(e.Button==MouseButtons.Left){hot=pressed=CellAt(e.X,Width);Invalidate();}}
  protected override void OnMouseUp(MouseEventArgs e){base.OnMouseUp(e);pressed=-1;Invalidate();}
  protected override void OnMouseCaptureChanged(EventArgs e){base.OnMouseCaptureChanged(e);pressed=-1;Invalidate();}
  protected override bool IsInputKey(Keys key)=>key==Keys.Left||key==Keys.Right||key==Keys.Home||key==Keys.End||base.IsInputKey(key);
  protected override void OnKeyDown(KeyEventArgs e){int next=e.KeyCode==Keys.Home?0:e.KeyCode==Keys.End?Count-1:e.KeyCode==Keys.Right?(sel+1)%Count:e.KeyCode==Keys.Left?(sel+Count-1)%Count:sel;if(next!=sel){Selected=next;e.Handled=true;}base.OnKeyDown(e);}
  protected override void OnMouseClick(MouseEventArgs e){if(e.Button!=MouseButtons.Left)return;Focus();Selected=CellAt(e.X,Width);base.OnMouseClick(e);}
  protected override AccessibleObject CreateAccessibilityInstance()=>new TabsAccessible(this);
  sealed class TabsAccessible:ControlAccessibleObject{
   readonly NavBar owner;
   public TabsAccessible(NavBar owner):base(owner){this.owner=owner;}
   public override int GetChildCount()=>Count;
   public override AccessibleObject GetChild(int index)=>index>=0&&index<Count?new TabAccessible(owner,index):null;
   public override AccessibleObject GetSelected()=>GetChild(owner.Selected);
   public override AccessibleObject GetFocused()=>owner.Focused?GetSelected():null;
  }
  sealed class TabAccessible:AccessibleObject{
   readonly NavBar owner;readonly int index;
   public TabAccessible(NavBar owner,int index){this.owner=owner;this.index=index;}
   public override string Name{get=>(index==InfoIndex&&owner.UpdateAvailable)?L.T("Инфо, есть обновление"):L.T(Labels[index]);set{}}
   public override AccessibleObject Parent=>owner.AccessibilityObject;
   public override AccessibleRole Role=>AccessibleRole.PageTab;
   public override AccessibleStates State=>AccessibleStates.Selectable|AccessibleStates.Focusable|
    (owner.Enabled?AccessibleStates.None:AccessibleStates.Unavailable)|
    (owner.Selected==index?AccessibleStates.Selected|(owner.Focused?AccessibleStates.Focused:AccessibleStates.None):AccessibleStates.None);
   public override Rectangle Bounds=>owner.RectangleToScreen(Pill(index,owner.Width,owner.Height,owner.K,Count));
   public override string DefaultAction=>L.En?"Select":"Выбрать";
   public override void DoDefaultAction(){if(owner.Enabled)owner.Selected=index;}
  }
  protected override void OnPaint(PaintEventArgs e){
   for(int i=0;i<Count;i++)hoverAlphaBuf[i]=hoverAs[i].Value;
   float dotPulse=updateDot&&Motion.Enabled?(0.55f+0.45f*(0.5f+0.5f*(float)Math.Sin(Stopwatch.GetTimestamp()*Math.PI*2/Stopwatch.Frequency/1.6))):1f;
   Paint(e.Graphics,Width,Height,K,selA.Value,updateDot,hot,pressed,hoverAlphaBuf,dotPulse);
   e.Graphics.SmoothingMode=SmoothingMode.AntiAlias;
   if(Focused&&ShowFocusCues){
    var r=Pill(sel,Width,Height,K,Count);
    var focusRect=new RectangleF(r.X+4*K,4*K,Math.Max(1f,r.Width-8*K),Math.Max(1f,Height-8*K));
    using(var p=Theme.Round(focusRect,Theme.RadiusMd*K))using(var pen=new Pen(Theme.Focus,1.5f*K))e.Graphics.DrawPath(pen,p);
   }
  }

  // Shared sector boundaries for painting and hit testing; rounding adjacent edges
  // together prevents seams at fractional DPI. The selection slides as one piece.
  internal static Rectangle Pill(float pos,int width,int height,float k,int count){
   float cell=width/(float)count;int x=(int)Math.Round(pos*cell),right=(int)Math.Round((pos+1)*cell);
   return new Rectangle(x,0,right-x,height);
  }
  internal static int CellAt(int x,int width){
   if(x<0||x>=width)return -1;
   for(int index=0;index<Count;index++)if(x<Pill(index,width,0,1f,Count).Right)return index;
   return -1;
  }
  internal new static void Paint(Graphics g,int width,int height,float k,float pos)=>Paint(g,width,height,k,pos,false);
  internal new static void Paint(Graphics g,int width,int height,float k,float pos,bool updateAvailable,int hot=-1,int pressed=-1,float[] hoverAlphas=null,float dotPulse=1f){
   g.SmoothingMode=SmoothingMode.AntiAlias;g.PixelOffsetMode=PixelOffsetMode.Half;
   using(var b=new SolidBrush(Theme.Card))g.FillRectangle(b,0,0,width,height);
   using(var pen=new Pen(Theme.Line,k))g.DrawLine(pen,0,k/2f,width,k/2f);
   int count=Count;
   var pill=Pill(pos,width,height,k,count);
   var activeRect=new RectangleF(pill.X+4*k,4*k,Math.Max(1f,pill.Width-8*k),Math.Max(1f,pill.Height-8*k));
   using(var p=Theme.Round(activeRect,Theme.RadiusMd*k)){
    using(var b=new SolidBrush(Theme.NavSel))g.FillPath(b,p);
    using(var rim=new Pen(Color.FromArgb(110,Theme.SegmentRim),1f))g.DrawPath(rim,p);
   }
   if(hoverAlphas!=null){
    for(int i=0;i<count&&i<hoverAlphas.Length;i++){
     float ha=i==pressed?1f:hoverAlphas[i];
     if(ha>0.01f&&(i!=pos||i==pressed)){
      var cell=Pill(i,width,height,k,count);
      var surface=new RectangleF(cell.X+4*k,4*k,Math.Max(1f,cell.Width-8*k),Math.Max(1f,height-8*k));
      using(var p=Theme.Round(surface,Theme.RadiusMd*k))using(var b=new SolidBrush(Color.FromArgb((int)((i==pressed?190:140)*ha),Theme.RowHover)))g.FillPath(b,p);
     }
    }
   }else if(hot>=0&&(hot!=pos||hot==pressed)){
    var cell=Pill(hot,width,height,k,count);
    var surface=new RectangleF(cell.X+4*k,4*k,Math.Max(1f,cell.Width-8*k),Math.Max(1f,height-8*k));
    using(var p=Theme.Round(surface,Theme.RadiusMd*k))using(var b=new SolidBrush(Color.FromArgb(hot==pressed?190:140,Theme.RowHover)))g.FillPath(b,p);
   }
   float barW=Math.Min(activeRect.Width*0.44f,22*k),barH=2*k;
   var barRect=new RectangleF(activeRect.X+(activeRect.Width-barW)/2f,activeRect.Y,barW,barH);
   using(var bp=Theme.Round(barRect,barH/2f))using(var bb=new SolidBrush(Theme.Accent))g.FillPath(bb,bp);
   var lfNorm=Theme.CachedPaintFont(Theme.MicroPt,k);var lfBold=Theme.CachedPaintFont(Theme.MicroPt,k,true);
   {
    const TextFormatFlags f=TextFormatFlags.HorizontalCenter|TextFormatFlags.VerticalCenter|TextFormatFlags.NoPadding|TextFormatFlags.SingleLine|TextFormatFlags.NoClipping;
    float iconSz=16*k,gap=4*k;
    int lh=TextRenderer.MeasureText(g,"Ag",lfBold,Size.Empty,TextFormatFlags.NoPadding|TextFormatFlags.SingleLine).Height;
    float top=pill.Y+(pill.Height-(iconSz+gap+lh))/2f+1*k;
    for(int i=0;i<count;i++){
     var cellPill=Pill(i,width,height,k,count);
     float active=Math.Max(0f,1f-Math.Abs(i-pos));
     Color iconInk=Theme.Mix(Theme.Muted,Theme.AccentHover,active);
     Color labelInk=Theme.Mix(Theme.Muted,Theme.Text,active);
     var iconBox=new RectangleF(cellPill.X+(cellPill.Width-iconSz)/2f,top,iconSz,iconSz);
     Icons.Draw(g,TabIcons[i],iconBox,iconInk);
     if(updateAvailable&&i==InfoIndex){
      float dot=5.5f*k;
      float dx=iconBox.Right-1f*k,dy=iconBox.Top-1f*k;
      if(dotPulse<0.99f){
       float halo=dot+3f*k*(1f-dotPulse);
       using(var hb=new SolidBrush(Color.FromArgb((int)(90*dotPulse),Theme.AccentHover)))g.FillEllipse(hb,dx-(halo-dot)/2f,dy-(halo-dot)/2f,halo,halo);
      }
      using(var db=new SolidBrush(Color.FromArgb((int)Math.Clamp(255*(0.75f+0.25f*dotPulse),0,255),Theme.AccentHover)))g.FillEllipse(db,dx,dy,dot,dot);
     }
     var lf=active>=0.5f?lfBold:lfNorm;
     TextRenderer.DrawText(g,L.T(Labels[i]),lf,new Rectangle(cellPill.X-(int)(4*k),(int)Math.Round(top+iconSz+gap),cellPill.Width+(int)(8*k),lh),labelInk,f);
    }
   }
  }
 }
}
