using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Drawing;
using System.Runtime.InteropServices;
using System.Linq;
using System.Windows.Forms;
namespace AGDNS {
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
  Label msgBody;PillButton[] msgButtons;bool msgSingleRight,msgStackedButtons;int msgLogicalWidth=380;IWin32Window msgOwner;PillButton defaultFocusButton;
  readonly List<(Control Control,float Points,bool Bold,bool Mono)> dialogFonts=new();
  float dialogFontScale;
  protected void CaptureDialogFonts(Control root,params Control[] exclude){
   dialogFonts.Clear();
   dialogFontScale=0f;
   var skip=exclude!=null&&exclude.Length>0?new HashSet<Control>(exclude):null;
   void Walk(Control parent){
    foreach(Control c in parent.Controls){
     if((skip==null||!skip.Contains(c))&&c is (Label or PillButton or LinkRow or ToggleRow or DarkCheckBox or DarkListBox or TextBox or RichTextBox or PathLabel)){
      var f=c.Font;
      if(f!=null){
       bool isMono=string.Equals(f.FontFamily.Name,Theme.MonoFont,StringComparison.OrdinalIgnoreCase);
       bool isEmbedded=f.FontFamily.Name.StartsWith("AGDNS Sans",StringComparison.OrdinalIgnoreCase);
       if((isEmbedded||isMono)&&f.Unit==GraphicsUnit.Point)
        dialogFonts.Add((c,f.SizeInPoints,Theme.IsBoldWeight(f),isMono));
      }
     }
     if(c.HasChildren)Walk(c);
    }
   }
   if(root!=null)Walk(root);
  }
  protected void ScaleDialogFonts(float scaleOverride=0f,bool force=false){
   if(dialogFonts.Count==0)return;
   float k=scaleOverride>0f?scaleOverride:EffectiveScale();
   if(!force&&Math.Abs(k-dialogFontScale)<0.001f)return;
   dialogFontScale=k;
   HashSet<Font> replaced=null;
   foreach(var (control,points,bold,mono) in dialogFonts){
    if(control.IsDisposed)continue;
    var old=control.Font;
    var next=mono?Theme.CachedMonoFont(points,k):Theme.CachedPaintFont(points,k,bold);
    if(ReferenceEquals(old,next))continue;
    control.Font=next;
    if(old!=null&&!Theme.IsCachedFont(old)&&!ReferenceEquals(old,Font))(replaced??=new HashSet<Font>()).Add(old);
   }
   if(replaced!=null){
    void ExcludeInUse(Control parent){
     foreach(Control c in parent.Controls){
      if(!c.IsDisposed&&c.Font!=null)replaced.Remove(c.Font);
      if(c.HasChildren)ExcludeInUse(c);
     }
    }
    ExcludeInUse(this);
    foreach(var f in replaced)f.Dispose();
   }
  }
  float EffectiveScale(){
   if(IsHandleCreated)return Theme.ScaleOf(this);
   if(msgOwner is Control oc&&oc.IsHandleCreated)return Theme.ScaleOf(oc);
   return Theme.ScaleOf(this);
  }
  void LayoutMessageDialog(float scaleOverride=0f){
   if(msgBody==null||msgButtons==null||msgButtons.Length==0)return;
   float k=scaleOverride>0f?scaleOverride:EffectiveScale();
   ScaleDialogFonts(k);
   RescaleDialogChrome(k);
   var work=Screen.FromControl(msgOwner is Control oc&&oc.IsHandleCreated?oc:(Control)this).WorkingArea;
   int margin=(int)Math.Round(16*k);
   int gap=(int)Math.Round(8*k);
   int btnH=(int)Math.Round(34*k);
   int bodyToBtnGap=(int)Math.Round(16*k);
   int bottomPad=(int)Math.Round(16*k);
   int w=(int)Math.Round(msgLogicalWidth*k);
   if(msgStackedButtons&&msgButtons.Length>0){
    int needBtn=msgButtons.Max(b=>b.PreferredWidth())-(int)Math.Round(12*k);
    int needW=needBtn+2*margin;
    int maxW=Math.Max(w,Math.Min((int)Math.Round(460*k),Math.Max(w,work.Width-2*margin)));
    if(needW>w)w=Math.Min(needW,maxW);
   }else if(!msgSingleRight&&msgButtons.Length==2){
    int needBtn=Math.Max(msgButtons[0].PreferredWidth(),msgButtons[1].PreferredWidth())-(int)Math.Round(18*k);
    int needW=2*Math.Max((int)Math.Round(110*k),needBtn)+gap+2*margin;
    int maxW=Math.Max(w,Math.Min((int)Math.Round(460*k),Math.Max(w,work.Width-2*margin)));
    if(needW>w)w=Math.Min(needW,maxW);
   }
   int maxWorkW=Math.Max((int)Math.Round(260*k),work.Width-margin);
   if(w>maxWorkW)w=maxWorkW;
   int topPad=(chromeBar!=null?chromeBar.Height:(int)Math.Round(ChromeH*k))+(int)Math.Round(14*k);
   int textW=Math.Max(80,w-2*margin);
   int bodyH=MeasureMessageBodyHeight(textW,k);
   msgBody.AutoSize=false;
   msgBody.Bounds=new Rectangle(margin,topPad,textW,bodyH);
   int btnTop=msgBody.Bottom+bodyToBtnGap;
   int btnBlockH;
   if(msgStackedButtons){
    int by=btnTop;
    for(int i=0;i<msgButtons.Length;i++){
     msgButtons[i].Bounds=new Rectangle(margin,by,textW,btnH);
     by+=btnH+(i+1<msgButtons.Length?gap:0);
    }
    btnBlockH=by-btnTop;
   }else if(msgSingleRight&&msgButtons.Length==1){
    int btnW=Math.Clamp(Math.Max((int)Math.Round(112*k),msgButtons[0].PreferredWidth()),(int)Math.Round(96*k),Math.Max(40,w-2*margin));
    msgButtons[0].Bounds=new Rectangle(w-margin-btnW,btnTop,btnW,btnH);
    btnBlockH=btnH;
   }else if(msgButtons.Length==2){
    int btnW=Math.Max(40,(w-2*margin-gap)/2);
    msgButtons[0].Bounds=new Rectangle(margin,btnTop,btnW,btnH);
    msgButtons[1].Bounds=new Rectangle(margin+btnW+gap,btnTop,Math.Max(40,w-margin-(margin+btnW+gap)),btnH);
    btnBlockH=btnH;
   }else{
    btnBlockH=btnH;
   }
   int totalH=btnTop+btnBlockH+bottomPad;
   if(totalH>work.Height){
    int overflow=totalH-work.Height;
    int shrunkBodyH=Math.Max((int)Math.Round(44*k),bodyH-overflow);
    msgBody.Bounds=new Rectangle(margin,topPad,textW,shrunkBodyH);
    btnTop=msgBody.Bottom+bodyToBtnGap;
    if(msgStackedButtons){
     int by=btnTop;
     for(int i=0;i<msgButtons.Length;i++){
      msgButtons[i].Top=by;
      by+=btnH+(i+1<msgButtons.Length?gap:0);
     }
     totalH=Math.Min(work.Height,by+bottomPad);
    }else{
     foreach(var b in msgButtons)b.Top=btnTop;
     totalH=Math.Min(work.Height,btnTop+btnH+bottomPad);
    }
   }
   ClientSize=new Size(w,totalH);
  }
  int MeasureMessageBodyHeight(int textW,float k){
   const TextFormatFlags flags=TextFormatFlags.WordBreak|TextFormatFlags.TextBoxControl|TextFormatFlags.NoPrefix;
   string text=msgBody?.Text??"";
   Font font=msgBody?.Font??Theme.FontBody();
   Size measured;
   if(IsHandleCreated){
    using var g=CreateGraphics();
    measured=TextRenderer.MeasureText(g,text,font,new Size(textW,int.MaxValue),flags);
   }else{
    measured=TextRenderer.MeasureText(text,font,new Size(textW,int.MaxValue),flags);
   }
   // Add breathing room for multi-line DPI rounding so bottom descenders never touch the button row.
   return Math.Max((int)Math.Round(22*k),measured.Height+(int)Math.Ceiling(6*k));
  }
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
   if(msgBody!=null){
    LayoutMessageDialog();
    var msgWork=Screen.FromControl(this).WorkingArea;
    if(!ShowWithoutActivation)Location=new Point(Math.Clamp(Left,msgWork.Left,msgWork.Right-Width),Math.Clamp(Top,msgWork.Top,msgWork.Bottom-Height));
    return;
   }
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
   ScaleDialogFonts();
   RescaleDialogChrome(Theme.ScaleOf(this));
   FitToWorkArea();
  }
  protected override void OnHandleCreated(EventArgs e){
   base.OnHandleCreated(e);
   WindowsCapabilities.ApplyDarkChrome(Handle,Theme.Bg,Theme.Text,Theme.Line,true);
   if(msgBody!=null)LayoutMessageDialog();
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
   ScaleDialogFonts();
   FitToWorkArea();
   if(!ShowWithoutActivation&&defaultFocusButton!=null&&defaultFocusButton.Enabled&&defaultFocusButton.CanFocus){
    ActiveControl=defaultFocusButton;
    defaultFocusButton.Focus();
   }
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
  int choiceIndex=2;
  internal int ChoiceResult=>choiceIndex;
  protected override bool ProcessCmdKey(ref Message msg,Keys key){
   if(key==Keys.Escape){DialogResult=DialogResult.Cancel;Close();return true;}
   if(key==Keys.Enter){
    if(ActiveControl==chromeClose){DialogResult=DialogResult.Cancel;Close();return true;}
    if(ActiveControl is PillButton pb&&pb.Enabled&&msgButtons!=null&&Array.IndexOf(msgButtons,pb)>=0){
     pb.InvokeOnClickForDialog();
     return true;
    }
    if(onEnter!=null&&onEnter())return true;
   }
   return base.ProcessCmdKey(ref msg,key);
  }

  static CompactDialog BuildAlertDialog(IWin32Window owner,string title,string message,string okText,bool danger){
   var dlg=CreateMessageDialog(owner,title,message);
   var ok=new PillButton{Text=okText??(L.En?"OK":"Понятно"),Font=Theme.FontBody(true),Fill=danger?Theme.Danger:Theme.Accent,TabIndex=0,AccessibleRole=AccessibleRole.PushButton};
   ok.Click+=(_,__)=>{dlg.DialogResult=DialogResult.OK;dlg.Close();};
   dlg.Controls.Add(ok);
   dlg.msgButtons=new[]{ok};
   dlg.msgSingleRight=true;
   dlg.defaultFocusButton=ok;
   dlg.CaptureDialogFonts(dlg);
   dlg.LayoutMessageDialog();
   dlg.onEnter=()=>{dlg.DialogResult=DialogResult.OK;dlg.Close();return true;};
   return dlg;
  }

  static CompactDialog BuildConfirmDialog(IWin32Window owner,string title,string message,string yesText,string noText,bool danger,bool defaultNo){
   var dlg=CreateMessageDialog(owner,title,message);
   var no=new PillButton{Text=noText??(L.En?"Cancel":"Отмена"),Font=Theme.FontBody(true),Fill=Theme.Raised,TabIndex=defaultNo?0:1,AccessibleRole=AccessibleRole.PushButton};
   var yes=new PillButton{Text=yesText??(L.En?"Continue":"Продолжить"),Font=Theme.FontBody(true),Fill=danger?Theme.Danger:Theme.Accent,TabIndex=defaultNo?1:0,AccessibleRole=AccessibleRole.PushButton};
   no.Click+=(_,__)=>{dlg.DialogResult=DialogResult.Cancel;dlg.Close();};
   yes.Click+=(_,__)=>{dlg.DialogResult=DialogResult.OK;dlg.Close();};
   dlg.Controls.Add(no);dlg.Controls.Add(yes);
   dlg.msgButtons=new[]{no,yes};
   dlg.msgSingleRight=false;
   dlg.defaultFocusButton=defaultNo?no:yes;
   dlg.CaptureDialogFonts(dlg);
   dlg.LayoutMessageDialog();
   dlg.onEnter=()=>{dlg.DialogResult=defaultNo?DialogResult.Cancel:DialogResult.OK;dlg.Close();return true;};
   return dlg;
  }

  static CompactDialog BuildChoose3Dialog(IWin32Window owner,string title,string message,string primaryText,string secondaryText,string cancelText,bool primaryDanger,int defaultButtonIndex){
   var dlg=CreateMessageDialog(owner,title,message);
   dlg.msgLogicalWidth=410;
   dlg.choiceIndex=2;
   var b0=new PillButton{Text=primaryText??(L.En?"Continue":"Продолжить"),Font=Theme.FontBody(true),Fill=primaryDanger?Theme.Danger:Theme.Accent,TabIndex=0,AccessibleRole=AccessibleRole.PushButton};
   var b1=new PillButton{Text=secondaryText??(L.En?"Check again":"Проверить снова"),Font=Theme.FontBody(true),Fill=Theme.Raised,TabIndex=1,AccessibleRole=AccessibleRole.PushButton};
   var b2=new PillButton{Text=cancelText??(L.En?"Cancel":"Отмена"),Font=Theme.FontBody(true),Fill=Theme.Raised,TabIndex=2,AccessibleRole=AccessibleRole.PushButton};
   b0.Click+=(_,__)=>{dlg.choiceIndex=0;dlg.DialogResult=DialogResult.Yes;dlg.Close();};
   b1.Click+=(_,__)=>{dlg.choiceIndex=1;dlg.DialogResult=DialogResult.Retry;dlg.Close();};
   b2.Click+=(_,__)=>{dlg.choiceIndex=2;dlg.DialogResult=DialogResult.Cancel;dlg.Close();};
   dlg.Controls.Add(b0);dlg.Controls.Add(b1);dlg.Controls.Add(b2);
   dlg.msgButtons=new[]{b0,b1,b2};
   dlg.msgStackedButtons=true;
   int safeIdx=Math.Clamp(defaultButtonIndex,0,2);
   dlg.defaultFocusButton=dlg.msgButtons[safeIdx];
   dlg.CaptureDialogFonts(dlg);
   dlg.LayoutMessageDialog();
   dlg.onEnter=()=>{dlg.msgButtons[safeIdx].InvokeOnClickForDialog();return true;};
   return dlg;
  }

  public static void Alert(IWin32Window owner,string title,string message,string okText=null,bool danger=false){
   using var dlg=BuildAlertDialog(owner,title,message,okText,danger);
   dlg.ShowDialog(owner);
  }

  public static bool Confirm(IWin32Window owner,string title,string message,string yesText=null,string noText=null,bool danger=false,bool defaultNo=false){
   using var dlg=BuildConfirmDialog(owner,title,message,yesText,noText,danger,defaultNo);
   return dlg.ShowDialog(owner)==DialogResult.OK;
  }

  public static int Choose3(IWin32Window owner,string title,string message,string primaryText,string secondaryText,string cancelText,bool primaryDanger=false,int defaultButtonIndex=2){
   using var dlg=BuildChoose3Dialog(owner,title,message,primaryText,secondaryText,cancelText,primaryDanger,defaultButtonIndex);
   var r=dlg.ShowDialog(owner);
   if(r==DialogResult.Yes)return 0;
   if(r==DialogResult.Retry)return 1;
   return 2;
  }

  static CompactDialog CreateMessageDialog(IWin32Window owner,string title,string message){
   var dlg=new CompactDialog{
    Text=title??"",FormBorderStyle=FormBorderStyle.None,BackColor=Theme.Bg,ForeColor=Theme.Text,
    ShowInTaskbar=false,AutoScaleMode=AutoScaleMode.None,
    StartPosition=owner!=null?FormStartPosition.CenterParent:FormStartPosition.CenterScreen,
    msgOwner=owner
   };
   float k=dlg.EffectiveScale();
   dlg.ClientSize=new Size((int)Math.Round(dlg.msgLogicalWidth*k),(int)Math.Round(200*k));
   dlg.BuildDialogChrome();
   var body=new Label{
    Text=message??"",UseMnemonic=false,Font=Theme.FontBody(),ForeColor=Theme.TextSub,BackColor=Theme.Bg,
    AutoSize=false
   };
   dlg.msgBody=body;
   dlg.Controls.Add(body);
   return dlg;
  }
#if TESTS
  internal static CompactDialog CreateConfirmForTest(IWin32Window owner,string title,string message,string yesText=null,string noText=null,bool danger=false,bool defaultNo=false)=>
   BuildConfirmDialog(owner,title,message,yesText,noText,danger,defaultNo);
  internal static CompactDialog CreateAlertForTest(IWin32Window owner,string title,string message,string okText=null,bool danger=false)=>
   BuildAlertDialog(owner,title,message,okText,danger);
  internal static CompactDialog CreateChoose3ForTest(IWin32Window owner,string title,string message,string primaryText,string secondaryText,string cancelText,bool primaryDanger=false,int defaultButtonIndex=2)=>
   BuildChoose3Dialog(owner,title,message,primaryText,secondaryText,cancelText,primaryDanger,defaultButtonIndex);
  internal PillButton DefaultFocusButtonForTest=>defaultFocusButton;
  internal Control ChromeCloseForTest=>chromeClose;
  internal bool DispatchKeyForTest(Keys key){var m=new Message();return ProcessCmdKey(ref m,key);}
  internal void RelayoutMessageForTest(float scaleOverride=0f)=>LayoutMessageDialog(scaleOverride);
  internal Rectangle MessageBodyBoundsForTest=>msgBody?.Bounds??Rectangle.Empty;
  internal Rectangle[] MessageButtonBoundsForTest=>msgButtons?.Select(b=>b.Bounds).ToArray()??Array.Empty<Rectangle>();
  internal int MeasuredBodyTextHeightForTest(float scaleOverride=0f)=>msgBody==null?0:MeasureMessageBodyHeight(Math.Max(80,msgBody.Width),scaleOverride>0f?scaleOverride:EffectiveScale());
#endif
 }
}
