using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Drawing;
using System.Runtime.InteropServices;
using System.Linq;
using System.Windows.Forms;
namespace AntigravityGeminiDns {
 internal class CompactDialog:Form {
  protected const int ChromeH=34;
#if TESTS
  bool offscreenCapture;
  protected override bool ShowWithoutActivation=>offscreenCapture||base.ShowWithoutActivation;
  internal void PrepareForCapture(){
   offscreenCapture=true;ShowInTaskbar=false;
   StartPosition=FormStartPosition.Manual;Location=new Point(-4000,-4000);
  }
#endif
  [DllImport("user32.dll")]static extern bool ReleaseCapture();
  [DllImport("user32.dll")]static extern IntPtr SendMessage(IntPtr hwnd,int message,IntPtr wParam,IntPtr lParam);
  Panel chromeBar;Label chromeTitle;CaptionButton chromeClose;
  protected internal void BuildDialogChrome(){
   float k=Theme.ScaleOf(this);
   var bar=chromeBar=new Panel{Dock=DockStyle.Top,Height=(int)Math.Round(ChromeH*k),BackColor=Theme.Bg};
   var title=chromeTitle=new Label{Text=Text,UseMnemonic=false,Dock=DockStyle.Fill,Padding=new Padding((int)Math.Round(16*k),0,0,1),TextAlign=ContentAlignment.MiddleLeft,ForeColor=Theme.Text,Font=Theme.F(9,true)};
   var close=chromeClose=new CaptionButton(true){Dock=DockStyle.Right,Width=(int)Math.Round(38*k),AccessibleName=L.T("Закрыть")};
   close.Click+=(_,__)=>Close();bar.Controls.Add(title);bar.Controls.Add(close);Controls.Add(bar);bar.BringToFront();
   bar.Paint+=(_,e)=>{using(var pen=new Pen(Theme.Divider))e.Graphics.DrawLine(pen,0,bar.Height-1,bar.Width,bar.Height-1);};
   void Drag(object s,MouseEventArgs e){if(e.Button!=MouseButtons.Left)return;ReleaseCapture();SendMessage(Handle,0x00A1,(IntPtr)2,IntPtr.Zero);}
   title.MouseDown+=Drag;bar.MouseDown+=Drag;
  }
  void RescaleDialogChrome(float k){
   if(chromeBar!=null)chromeBar.Height=(int)Math.Round(ChromeH*k);
   if(chromeTitle!=null)chromeTitle.Padding=new Padding((int)Math.Round(16*k),0,0,1);
   if(chromeClose!=null)chromeClose.Width=(int)Math.Round(38*k);
  }
  static IEnumerable<PillButton> WalkButtons(Control root){
   foreach(Control c in root.Controls){
    if(c is PillButton pb)yield return pb;
    foreach(var nested in WalkButtons(c))yield return nested;
   }
  }
  internal void FitToWorkArea(){
   var work=Screen.FromControl(this).WorkingArea;if(Height>work.Height)Height=work.Height;if(Width>work.Width)Width=work.Width;
   float k=Theme.ScaleOf(this);
   RescaleDialogChrome(k);
   int margin=(int)Math.Round(14*k),gap=(int)Math.Round(8*k);
   var buttons=WalkButtons(this).OrderBy(b=>b.Parent==this?b.Left:PointToClient(b.Parent.PointToScreen(b.Location)).X).ToArray();
   if(buttons.Length==2){
    if(buttons[0].Parent==this&&buttons[1].Parent==this){
     int width=Math.Max(40,(ClientSize.Width-2*margin-gap)/2);
     buttons[0].Left=margin;buttons[0].Width=width;buttons[1].Left=margin+width+gap;buttons[1].Width=width;
    }else if(buttons[0].Parent is TableLayoutPanel tlp&&buttons[1].Parent==tlp){
     int padV=(int)Math.Round(10*k),padB=(int)Math.Round(14*k),btnH=(int)Math.Round(34*k);
     tlp.Padding=new Padding((int)Math.Round(10*k),padV,(int)Math.Round(10*k),padB);
     tlp.Height=Math.Min(Math.Max(btnH+padV+padB,tlp.Height),Math.Max(btnH+8,ClientSize.Height/3));
     var m=new Padding((int)Math.Round(4*k),0,(int)Math.Round(4*k),0);
     buttons[0].Margin=m;buttons[1].Margin=m;
     tlp.PerformLayout();
    }
   }
   if(!ShowWithoutActivation)Location=new Point(Math.Clamp(Left,work.Left,work.Right-Width),Math.Clamp(Top,work.Top,work.Bottom-Height));
  }
  protected override void OnDpiChanged(DpiChangedEventArgs e){
   base.OnDpiChanged(e);
   RescaleDialogChrome(Theme.ScaleOf(this));
   FitToWorkArea();
  }
  protected override void OnHandleCreated(EventArgs e){
   base.OnHandleCreated(e);
   WindowsCapabilities.ApplyDarkChrome(Handle,Theme.Bg,Theme.Text,Theme.Line,true);
   if(Motion.Enabled&&!ShowWithoutActivation)Opacity=0;
  }
  protected override void OnPaint(PaintEventArgs e){
   base.OnPaint(e);
   if(!WindowsCapabilities.SupportsDwmBorderColor){
    using var pen=new Pen(Theme.Line,1f);
    e.Graphics.DrawRectangle(pen,0,0,ClientSize.Width-1,ClientSize.Height-1);
   }
  }
  protected override void OnShown(EventArgs e){
   base.OnShown(e);
   FitToWorkArea();
   if(Motion.Enabled&&!ShowWithoutActivation){
    long start=Stopwatch.GetTimestamp();
    Motion.Run(()=>{
     if(IsDisposed)return false;
     if(!Motion.Enabled){Opacity=1;return false;}
     float t=(float)((Stopwatch.GetTimestamp()-start)*1000.0/Stopwatch.Frequency/140.0);
     if(t>=1f){Opacity=1;return false;}
     Opacity=Motion.EaseOutQuint(t);
     return true;
    });
   }else if(Opacity<1){
    Opacity=1;
   }
  }
  Func<bool> onEnter;
  protected override bool ProcessCmdKey(ref Message msg,Keys key){
   if(key==Keys.Escape){Close();return true;}
   if(key==Keys.Enter&&onEnter!=null&&onEnter())return true;
   return base.ProcessCmdKey(ref msg,key);
  }

  public static void Alert(IWin32Window owner,string title,string message,string okText=null,bool danger=false){
   using var dlg=CreateMessageDialog(owner,title,message,out float k,out int bodyBottom);
   int margin=(int)Math.Round(16*k),btnH=(int)Math.Round(34*k),btnW=(int)Math.Round(112*k);
   var ok=new PillButton{Text=okText??(L.En?"OK":"Понятно"),Fill=danger?Theme.Danger:Theme.Accent,Width=btnW,Height=btnH,Location=new Point(dlg.ClientSize.Width-margin-btnW,bodyBottom+(int)Math.Round(14*k))};
   ok.Click+=(_,__)=>{dlg.DialogResult=DialogResult.OK;dlg.Close();};
   dlg.Controls.Add(ok);
   dlg.ClientSize=new Size(dlg.ClientSize.Width,ok.Bottom+(int)Math.Round(16*k));
   dlg.onEnter=()=>{dlg.DialogResult=DialogResult.OK;dlg.Close();return true;};
   dlg.ShowDialog(owner);
  }

  public static bool Confirm(IWin32Window owner,string title,string message,string yesText=null,string noText=null,bool danger=false,bool defaultNo=false){
   using var dlg=CreateMessageDialog(owner,title,message,out float k,out int bodyBottom);
   int margin=(int)Math.Round(16*k),gap=(int)Math.Round(8*k),btnH=(int)Math.Round(34*k),btnW=(dlg.ClientSize.Width-2*margin-gap)/2;
   var no=new PillButton{Text=noText??(L.En?"Cancel":"Отмена"),Fill=Theme.Raised,Width=btnW,Height=btnH,Location=new Point(margin,bodyBottom+(int)Math.Round(14*k))};
   var yes=new PillButton{Text=yesText??(L.En?"Continue":"Продолжить"),Fill=danger?Theme.Danger:Theme.Accent,Width=btnW,Height=btnH,Location=new Point(margin+btnW+gap,no.Top)};
   no.Click+=(_,__)=>{dlg.DialogResult=DialogResult.Cancel;dlg.Close();};
   yes.Click+=(_,__)=>{dlg.DialogResult=DialogResult.OK;dlg.Close();};
   dlg.Controls.Add(no);dlg.Controls.Add(yes);
   dlg.ClientSize=new Size(dlg.ClientSize.Width,yes.Bottom+(int)Math.Round(16*k));
   dlg.onEnter=()=>{dlg.DialogResult=defaultNo?DialogResult.Cancel:DialogResult.OK;dlg.Close();return true;};
   return dlg.ShowDialog(owner)==DialogResult.OK;
  }

  static CompactDialog CreateMessageDialog(IWin32Window owner,string title,string message,out float k,out int bodyBottom){
   var dlg=new CompactDialog{
    Text=title??"",FormBorderStyle=FormBorderStyle.None,BackColor=Theme.Bg,ForeColor=Theme.Text,
    ShowInTaskbar=false,AutoScaleMode=AutoScaleMode.Dpi,AutoScaleDimensions=new SizeF(96,96),
    StartPosition=owner!=null?FormStartPosition.CenterParent:FormStartPosition.CenterScreen
   };
   k=Theme.ScaleOf(dlg);
   int w=(int)Math.Round(380*k),margin=(int)Math.Round(16*k),topPad=(int)Math.Round((ChromeH+14)*k);
   dlg.ClientSize=new Size(w,(int)Math.Round(200*k));
   dlg.BuildDialogChrome();
   var body=new Label{
    Text=message??"",UseMnemonic=false,Font=Theme.FontBody(),ForeColor=Theme.TextSub,BackColor=Theme.Bg,
    Location=new Point(margin,topPad),MaximumSize=new Size(w-2*margin,0),AutoSize=true
   };
   dlg.Controls.Add(body);
   body.PerformLayout();
   bodyBottom=body.Bottom;
   return dlg;
  }
 }
}
