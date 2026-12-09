using System;
using System.Drawing;
using System.Runtime.InteropServices;
using System.Threading;
using System.Threading.Tasks;
using System.Windows.Forms;

namespace AntigravityGeminiDns {
 public sealed partial class MainForm {
  internal PillButton BridgeActionForTest=>bridge;
  internal bool ContextFitsForTest=>ContextTextHeight()<=subLabel.Height;
  internal bool MainEdgesForTest=>scopeSel.Left==profileSelect.Left&&scopeSel.Right==profileSelect.Right&&Math.Abs(bridge.Left+bridge.Width/2-profileSelect.Left-profileSelect.Width/2)<=2;
  internal bool ServiceReadyForTest=>ServiceReady;
  internal string ServiceKeyboardDiagnosticsForTest{get;private set;}
  internal bool ServiceKeyboardForTest(){
   Activate();bridge.Select();Application.DoEvents();
   // Native foreground focus can move to another verification window. The
   // form's ActiveControl still records the actual WinForms keyboard route.
   // When this form owns native focus, also require the destination to own it.
   bool At(Control control)=>ActiveControl==control&&(!ContainsFocus||control.Focused);
   bool primary=At(bridge);string start=$"primary={primary}, active={ActiveControl?.GetType().Name}, native={ContainsFocus}/{bridge.Focused}";
   bool next=SelectNextControl(bridge,true,true,true,false);bool services=At(scopeSel);
   bool profileNext=SelectNextControl(scopeSel,true,true,true,false);bool profile=At(profileSelect);
   bool previous=SelectNextControl(profileSelect,false,true,true,false);bool back=At(scopeSel);
   ServiceKeyboardDiagnosticsForTest=$"{start}; next={next}/{services}; profile={profileNext}/{profile}; reverse={previous}/{back}; active={ActiveControl?.GetType().Name}, native={ContainsFocus}/{scopeSel.Focused}; tabs={bridge.TabIndex}/{scopeSel.TabIndex}/{profileSelect.TabIndex}, stops={bridge.TabStop}/{scopeSel.TabStop}/{profileSelect.TabStop}";
   return primary&&next&&services&&profileNext&&profile&&previous&&back&&scopeSel.AccessibleName==L.T("Сервисы")&&serviceDoctor.Parent==logsPanel;
  }
  internal bool ServiceScrollReachableForTest(){
   FitServiceViewport();var page=pages[TabBridge];page.ScrollControlIntoView(profileSelect);Application.DoEvents();
   var actual=page.RectangleToClient(profileSelect.RectangleToScreen(profileSelect.ClientRectangle));
   bool accessible=actual.Bottom<=page.ClientRectangle.Bottom&&actual.Top>=0&&nav.Bottom<=Height;
   page.AutoScrollPosition=Point.Empty;return accessible;
  }
  internal bool DetailsFooterReachableForTest(){
   ShowDetails(null);FitServiceViewport();
   bool visible=GetClientRect(Handle,out var rect)&&detailsPanel.Bottom<=rect.Bottom&&detailsCopy.Bottom<=detailsPanel.ClientRectangle.Bottom&&detailsBox.Bottom<=detailsCopy.Top;
   detailsPanel.Visible=false;return visible;
  }
  [DllImport("user32.dll",EntryPoint="SendMessageW")]static extern IntPtr SendScrollMessageForTest(IntPtr hwnd,int msg,IntPtr wParam,IntPtr lParam);
  internal System.Collections.Generic.List<string> LiveTextFitProblemsForTest(string where){
   var bad=new System.Collections.Generic.List<string>();
   string title=statusLabel.Text??"";
   var titleSize=TextRenderer.MeasureText(title,statusLabel.Font,Size.Empty,TextFormatFlags.NoPadding|TextFormatFlags.SingleLine);
   if(titleSize.Width>statusLabel.Width)bad.Add(where+" title width "+titleSize.Width+">"+statusLabel.Width);
   if(titleSize.Height>statusLabel.Height+1)bad.Add(where+" title height "+titleSize.Height+">"+statusLabel.Height);
   if(subLabel.Visible&&!string.IsNullOrWhiteSpace(subLabel.Text)){
    int subNeed=ContextTextHeight();
    if(subNeed>subLabel.Height)bad.Add(where+" body height "+subNeed+">"+subLabel.Height);
   }
   foreach(var g in MainGeometryProblems())bad.Add(where+" geom: "+g);
   if(PrimaryButtons!=1||!PrimaryButtonOnTop||MainButtonsOverlap)
    bad.Add(where+" buttons(main="+PrimaryButtons+",top="+PrimaryButtonOnTop+",overlap="+MainButtonsOverlap+")");
   return bad;
  }
  internal System.Collections.Generic.List<string> SmokeCodeEntryTextFitForTest(string name,string titleText,string detailText){
   known=true;needsRestore=false;isActive=false;recoveryNeeded=false;busy=false;checking=false;health=null;offer=null;
   Title(()=>titleText);
   Detail(()=>detailText);
   subLabel.Text=CompactStatusDetail;
   UpdateButtons();
   Application.DoEvents();
   return LiveTextFitProblemsForTest(name);
  }
  internal void ShiftSubLabelForOverlapTest(int deltaY){subLabel.Top+=deltaY;}
  internal System.Collections.Generic.List<string> DetailsScrollProblemsForTest(string extraText,bool expectScroll){
   var bad=new System.Collections.Generic.List<string>();
   ShowDetails(null,extraText);
   if(!expectScroll){
    detailsBox.Text=extraText;
    detailsBox.SelectionStart=0;detailsBox.SelectionLength=0;
    detailsScroll?.SyncFromTarget();
    LayoutDetailsBox();
   }
   Application.DoEvents();
   try{
    if(!detailsPanel.Visible){bad.Add("detailsPanel not visible");return bad;}
    if(detailsScroll.Visible!=expectScroll)bad.Add("detailsScroll.Visible="+detailsScroll.Visible+" expected="+expectScroll);
    if(detailsScroll.Visible&&detailsBox.Right>detailsScroll.Left)bad.Add("detailsBox overlaps detailsScroll");
    if(detailsBox.Bottom>detailsCopy.Top)bad.Add("detailsBox overlaps detailsCopy");
    if(expectScroll&&detailsBox.TextLength>0){
     const int EM_GETFIRSTVISIBLELINE=0x00CE;
     int first0=(int)SendScrollMessageForTest(detailsBox.Handle,EM_GETFIRSTVISIBLELINE,IntPtr.Zero,IntPtr.Zero);
     for(int i=0;i<30;i++){detailsScroll.ScrollByWheel(-360);Application.DoEvents();}
     int first1=(int)SendScrollMessageForTest(detailsBox.Handle,EM_GETFIRSTVISIBLELINE,IntPtr.Zero,IntPtr.Zero);
     if(first1<=first0)bad.Add("detailsScroll did not advance ("+first0+"->"+first1+")");
     int lastPosY=detailsBox.GetPositionFromCharIndex(detailsBox.TextLength-1).Y;
     if(lastPosY<0||lastPosY>=detailsBox.ClientSize.Height)bad.Add("last visible fragment unreachable (y="+lastPosY+", clientH="+detailsBox.ClientSize.Height+")");
    }
   }finally{
    detailsPanel.Visible=false;
    LeaveOverlayFocus();
    Application.DoEvents();
   }
   return bad;
  }
 }
}
