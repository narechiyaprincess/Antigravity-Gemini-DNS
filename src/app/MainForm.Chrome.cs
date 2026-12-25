using System;
using System.Drawing;
using System.Runtime.InteropServices;
using System.Windows.Forms;

namespace AGDNS {
 public sealed partial class MainForm {
  sealed class ChromeBarPanel:Panel{
   public ChromeBarPanel(){SetStyle(ControlStyles.AllPaintingInWmPaint|ControlStyles.OptimizedDoubleBuffer|ControlStyles.UserPaint|ControlStyles.ResizeRedraw,true);}
  }
  readonly ChromeBarPanel windowBar=new ChromeBarPanel();
  readonly CaptionButton windowMinimize=new CaptionButton(false),windowClose=new CaptionButton(true);
  readonly LogoBox windowMark=new LogoBox();
  readonly Label windowTitle=new Label(),windowVersion=new Label();
  bool fixingWindow;
  partial void OverrideWorkAreaForTests(ref bool handled,ref Rectangle area);
  Rectangle WindowWorkArea(){bool handled=false;Rectangle area=default;OverrideWorkAreaForTests(ref handled,ref area);return handled?area:Screen.FromControl(this).WorkingArea;}
  [DllImport("user32.dll")]static extern bool ReleaseCapture();
  [DllImport("user32.dll")]static extern IntPtr SendMessage(IntPtr hwnd,int message,IntPtr wParam,IntPtr lParam);

  void BuildChrome(){
   windowBar.BackColor=Theme.Bg;windowBar.TabStop=false;Controls.Add(windowBar);
   windowMark.TabStop=false;windowBar.Controls.Add(windowMark);
   windowTitle.Text="AGDNS";windowTitle.Font=Theme.F(Theme.LinkTitlePt,true);windowTitle.ForeColor=Theme.HeaderBrand;
   windowTitle.Padding=Padding.Empty;windowTitle.Margin=Padding.Empty;
   windowTitle.TextAlign=ContentAlignment.MiddleLeft;windowTitle.BackColor=Theme.Bg;windowTitle.UseMnemonic=false;windowBar.Controls.Add(windowTitle);
   windowVersion.Text=AppInfo.Version;windowVersion.Visible=true;windowVersion.Font=Theme.FontMeta();windowVersion.ForeColor=Theme.HeaderVersion;
   windowVersion.Padding=Padding.Empty;windowVersion.Margin=Padding.Empty;
   windowVersion.TextAlign=ContentAlignment.MiddleLeft;windowVersion.BackColor=Theme.Bg;windowVersion.UseMnemonic=false;windowBar.Controls.Add(windowVersion);
   windowBar.Controls.Add(windowMinimize);windowBar.Controls.Add(windowClose);
   windowMinimize.TabIndex=100;windowClose.TabIndex=101;
   windowMinimize.Click+=(_,__)=>WindowState=FormWindowState.Minimized;
   windowClose.Click+=(_,__)=>Close();
   void Drag(object sender,MouseEventArgs e){if(e.Button!=MouseButtons.Left)return;ReleaseCapture();SendMessage(Handle,0x00A1,(IntPtr)2,IntPtr.Zero);}
   windowBar.MouseDown+=Drag;windowTitle.MouseDown+=Drag;windowVersion.MouseDown+=Drag;windowMark.MouseDown+=Drag;
   windowBar.Paint+=(_,e)=>{
    float s=Theme.ScaleOf(windowBar);
    using(var pen=new Pen(Theme.Divider)){
     e.Graphics.DrawLine(pen,0,windowBar.Height-1,windowBar.Width,windowBar.Height-1);
     int sepX=(int)Math.Round(39*s),sepH=(int)Math.Round(14*s),sepY=(windowBar.Height-1-sepH)/2;
     e.Graphics.DrawLine(pen,sepX,sepY,sepX,sepY+sepH);
    }
    if(!WindowsCapabilities.SupportsDwmBorderColor){
     using(var bpen=new Pen(Theme.Line,1f)){
      e.Graphics.DrawLine(bpen,0,0,windowBar.Width-1,0);
      e.Graphics.DrawLine(bpen,0,0,0,windowBar.Height-1);
      e.Graphics.DrawLine(bpen,windowBar.Width-1,0,windowBar.Width-1,windowBar.Height-1);
     }
    }
   };
   LayoutChrome(1f,W);
  }
  void LayoutChrome(float scale,int width){
   if(windowBar==null||windowTitle==null)return;
   int R(int value)=>(int)Math.Round(value*scale);
   int barH=R(ChromeH);
   windowBar.SetBounds(0,0,width,barH);
   windowMark.SetBounds(R(14),R(8),R(18),R(18));
   int titleX=R(47),maxRight=width-R(86);
   const TextFormatFlags measFlags=TextFormatFlags.SingleLine|TextFormatFlags.NoPrefix;
   var titlePref=windowTitle.GetPreferredSize(Size.Empty);
   var titleGdi=TextRenderer.MeasureText(windowTitle.Text??"",windowTitle.Font,Size.Empty,measFlags);
   int titleW=Math.Min(Math.Max(1,maxRight-titleX),Math.Max(titlePref.Width,titleGdi.Width));
   int titleH=Math.Max(R(16),Math.Max(titlePref.Height,titleGdi.Height));
   int titleY=Math.Max(0,(barH-1-titleH)/2);
   windowTitle.AutoSize=false;
   windowTitle.SetBounds(titleX,titleY,titleW,titleH);
   int verX=windowTitle.Right+R(4),verAvail=Math.Max(0,maxRight-verX);
   var verPref=windowVersion.GetPreferredSize(Size.Empty);
   var verGdi=TextRenderer.MeasureText(windowVersion.Text??"",windowVersion.Font,Size.Empty,measFlags);
   int verW=Math.Max(verPref.Width,verGdi.Width);
   int verH=Math.Max(R(14),Math.Max(verPref.Height,verGdi.Height));
   windowVersion.AutoSize=false;
   windowVersion.Visible=verAvail>=verW&&verW>0;
   int verY=Math.Max(0,(barH-1-verH)/2+R(1));
   windowVersion.SetBounds(verX,verY,Math.Min(verAvail,verW),verH);
   windowMinimize.SetBounds(width-R(80),0,R(40),barH-1);windowClose.SetBounds(width-R(40),0,R(40),barH-1);
   windowMinimize.AccessibleName=L.En?"Minimize":"Свернуть";windowClose.AccessibleName=L.En?"Close":"Закрыть";
   windowBar.BringToFront();
  }
  void FixWindowSize(){
   if(fixingWindow||!IsHandleCreated||WindowState==FormWindowState.Minimized)return;
   fixingWindow=true;
   try{
    float scale=DeviceDpi/96f;var work=WindowWorkArea();
    var size=new Size(Math.Min(work.Width,(int)Math.Round(W*scale)),Math.Min(work.Height,(int)Math.Round(H*scale)));
    MinimumSize=Size.Empty;MaximumSize=Size.Empty;
    if(WindowState==FormWindowState.Maximized)WindowState=FormWindowState.Normal;
    // WinForms may constrain MinimumSize just inside the monitor work area.
    // Lock the other bounds to the accepted value rather than leaving a resize gap.
    MinimumSize=size;size=MinimumSize;MaximumSize=size;Size=size;
    var fitted=new Point(Math.Clamp(Left,work.Left,Math.Max(work.Left,work.Right-Width)),Math.Clamp(Top,work.Top,Math.Max(work.Top,work.Bottom-Height)));
    Location=windowSession.FitLocation(fitted);   // a render/self-test window keeps its size logic but stays off the desktop (see the constructor)
   }finally{fixingWindow=false;}
  }
  protected override void WndProc(ref Message m){
   if(m.Msg==0x0112){long command=m.WParam.ToInt64()&0xFFF0;if(command==0xF000||command==0xF030){m.Result=IntPtr.Zero;return;}}
   bool dpi=m.Msg==0x02E0;
   if(dpi){MinimumSize=Size.Empty;MaximumSize=Size.Empty;}
   base.WndProc(ref m);
   if(dpi){FixWindowSize();FitServiceViewport();}
  }
 }

 internal sealed partial class CaptionButton:Surface {
  readonly bool close;bool hot,down;readonly Anim hoverA,downA;
  public CaptionButton(bool close){
   this.close=close;AccessibleRole=AccessibleRole.PushButton;Cursor=Cursors.Hand;
   hoverA=new Anim(this,0f,100);downA=new Anim(this,0f,70);
  }
  protected override void OnMouseEnter(EventArgs e){hot=true;hoverA.To(1f);base.OnMouseEnter(e);}
  protected override void OnMouseLeave(EventArgs e){hot=false;down=false;hoverA.To(0f);downA.To(0f);base.OnMouseLeave(e);}
  protected override void OnMouseDown(MouseEventArgs e){if(e.Button==MouseButtons.Left){down=true;downA.To(1f);}base.OnMouseDown(e);}
  protected override void OnMouseUp(MouseEventArgs e){if(down){down=false;downA.To(0f);}base.OnMouseUp(e);}
  protected override void OnEnabledChanged(EventArgs e){if(!Enabled){hot=false;down=false;hoverA.To(0f,true);downA.To(0f,true);}base.OnEnabledChanged(e);}
  protected override bool IsInputKey(Keys key)=>key==Keys.Space||key==Keys.Enter||base.IsInputKey(key);
  protected override void OnKeyUp(KeyEventArgs e){if(e.KeyCode==Keys.Space||e.KeyCode==Keys.Enter){OnClick(EventArgs.Empty);e.Handled=true;}base.OnKeyUp(e);}
  protected override void OnPaint(PaintEventArgs e){
   var g=e.Graphics;
   Color bg=Theme.HighContrast
    ?(hot?(close?SystemColors.Highlight:SystemColors.ControlLight):SystemColors.Window)
    :Theme.Mix(Theme.Mix(Theme.Bg,close?Theme.Danger:Theme.Soft,hoverA.Value),close?Theme.DangerPressed:Theme.NeutralPressed,downA.Value);
   g.Clear(bg);
   g.SmoothingMode=System.Drawing.Drawing2D.SmoothingMode.AntiAlias;
   float k=Theme.ScaleOf(this),cx=Width/2f,cy=Height/2f;
   Color ink=Theme.HighContrast?(hot?SystemColors.HighlightText:SystemColors.WindowText):Theme.Mix(Theme.Muted,Theme.Text,Math.Max(hoverA.Value,downA.Value));
   using(var pen=new Pen(ink,1.25f*k)){
    if(close){g.DrawLine(pen,cx-4*k,cy-4*k,cx+4*k,cy+4*k);g.DrawLine(pen,cx+4*k,cy-4*k,cx-4*k,cy+4*k);}
    else g.DrawLine(pen,cx-5*k,cy,cx+5*k,cy);
   }
   if(Focused&&ShowFocusCues)Theme.FocusRing(g,this,3);
  }
 }
}
