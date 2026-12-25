using System;
using System.Drawing;
using System.Windows.Forms;

namespace AGDNS {
 public sealed partial class MainForm {
  Panel diagnosticPanel;
  DoctorView diagnosticView;
  void ShowDiagnostic(DoctorReport report=null,string message=null,string focusLayerId=null){
   if(diagnosticPanel==null){
    diagnosticPanel=new Panel{BackColor=Theme.Bg,Visible=false};
    diagnosticView=new DoctorView{Dock=DockStyle.Fill};
    diagnosticView.CloseRequested+=()=>CloseDiagnosticPanel(restoreTab:true);
    diagnosticView.RecheckRequested+=async()=>await DoctorAsync();
    diagnosticPanel.Controls.Add(diagnosticView);Controls.Add(diagnosticPanel);
    CaptureControlFonts(diagnosticPanel);
    ScalePageFonts();
   }
   diagnosticView.ShowReport(report,message,busy||doctorRunning||reportRunning,focusLayerId);
   diagnosticPanel.Visible=true;FitDiagnostic();diagnosticPanel.BringToFront();EnterOverlayFocus(diagnosticView.CloseButton);
  }
  void FitDiagnostic(){
   if(diagnosticPanel==null||!IsHandleCreated)return;
   int top=(int)Math.Round(ChromeH*LayoutScale);
   diagnosticPanel.SetBounds(0,top,nav.Width,Math.Max(1,nav.Top-top));
  }
  void RelabelDiagnosticView(){
   if(diagnosticView!=null)diagnosticView.Relabel();
  }
  
  
  
 }

 // One compact surface shared by the live main window and diagnostic snapshots.
 internal sealed partial class DoctorView:UserControl {
  readonly Label title=new Label(),verdict=new Label(),stamp=new Label();
  readonly RoundPanel summaryCard=new RoundPanel{Fill=Theme.Card,Border=Theme.Divider,Radius=Theme.RadiusCtrl};
  readonly RoundPanel rowsCard=new RoundPanel{Fill=Theme.Card,Border=Theme.Divider,Radius=Theme.RadiusCtrl};
  readonly Panel rows=new Panel();
  readonly PillButton close=new PillButton(),copy=new PillButton(),recheck=new PillButton();
  Font layerNameFont=Theme.CachedPaintFont(8.5f,1f,true),layerMetaFont=Theme.CachedPaintFont(8f,1f,false);
  int layerFontDpi=96;
  void EnsureLayerFonts(){
   int dpi=FindForm()?.DeviceDpi??DeviceDpi;
   if(dpi<=0)dpi=96;
   if(dpi==layerFontDpi)return;
   layerFontDpi=dpi;
   float scale=dpi/96f;
   layerNameFont=Theme.CachedPaintFont(8.5f,scale,true);
   layerMetaFont=Theme.CachedPaintFont(8f,scale,false);
  }
  internal Control CloseButton=>close;
  DoctorReport report;
  public event Action CloseRequested,RecheckRequested;
  public DoctorView(){
   AutoScaleMode=AutoScaleMode.Dpi;AutoScaleDimensions=new SizeF(96,96);
   BackColor=Theme.Bg;ForeColor=Theme.Text;Font=Theme.FontBody();
   title.Text=L.T("Диагностика");title.Font=Theme.FontPageTitle();
   verdict.Font=Theme.FontBody(true);verdict.AutoEllipsis=true;verdict.BackColor=Color.Transparent;verdict.UseMnemonic=false;
   stamp.Font=Theme.FontMeta();stamp.ForeColor=Theme.Muted;stamp.AutoEllipsis=true;stamp.BackColor=Color.Transparent;stamp.UseMnemonic=false;
   summaryCard.Controls.AddRange(new Control[]{verdict,stamp});
   rows.AutoScroll=true;rows.BackColor=Theme.Card;
   rows.HandleCreated+=(_,__)=>{try{SetWindowTheme(rows.Handle,"DarkMode_Explorer",null);}catch{}};
   rowsCard.Controls.Add(rows);
   close.Text=L.T("Назад");close.Icon=IconKind.Back;close.Font=Theme.FontSupport(true);close.SetFill(Theme.Raised);close.ForeColor=Theme.Text;close.Click+=(_,__)=>CloseRequested?.Invoke();
   copy.Text=L.T("Копировать");copy.Icon=IconKind.Copy;copy.Font=Theme.FontBody(true);copy.SetFill(Theme.Raised);copy.ForeColor=Theme.Text;copy.Click+=(_,__)=>{if(report!=null&&MainForm.TryCopyText(report.ToText()))MainForm.Flash(copy,L.T("Скопировано"));};
   recheck.Text=L.T("Повторить");recheck.Icon=IconKind.Refresh;recheck.Font=Theme.FontBody(true);recheck.SetFill(Theme.Accent);recheck.ForeColor=Theme.ActionOn;recheck.Click+=(_,__)=>RecheckRequested?.Invoke();
   foreach(var button in new[]{close,copy,recheck}){button.AccessibleRole=AccessibleRole.PushButton;button.AccessibleName=button.Text;}
   close.TabIndex=0;rowsCard.TabIndex=1;copy.TabIndex=2;recheck.TabIndex=3;
   Controls.AddRange(new Control[]{title,summaryCard,rowsCard,close,copy,recheck});
   Resize+=(_,__)=>Arrange();
  }
  int R(int v)=>(int)Math.Round(v*(FindForm()?.DeviceDpi??DeviceDpi)/96f);
  protected override void OnDpiChangedAfterParent(EventArgs e){base.OnDpiChangedAfterParent(e);EnsureLayerFonts();Arrange();}
  void Arrange(){
   if(rows==null||rowsCard==null)return;
   EnsureLayerFonts();
   int pad=R(Theme.ContentInset),width=Math.Max(1,ClientSize.Width-2*pad),btnH=R(32),footer=Math.Max(R(100),ClientSize.Height-btnH-R(12));
   int backW=Math.Min(width,Math.Max(R(96),close.CompactWidth()));
   title.SetBounds(pad,R(8),Math.Max(1,width-backW-R(8)),R(26));close.SetBounds(ClientSize.Width-pad-backW,R(6),backW,R(28));
   int verdictW=Math.Max(40,width-R(24));
   int verdictMeasured=TextRenderer.MeasureText(verdict.Text??"",verdict.Font,new Size(verdictW,int.MaxValue/4),TextFormatFlags.WordBreak|TextFormatFlags.NoPrefix).Height;
   int verdictH=Math.Clamp(verdictMeasured+R(2),R(20),R(76));
   int stampH=R(16);
   int summaryH=R(8)+verdictH+R(4)+stampH+R(8);
   summaryCard.SetBounds(pad,R(38),width,summaryH);
   verdict.SetBounds(R(12),R(8),verdictW,verdictH);stamp.SetBounds(R(12),R(8)+verdictH+R(4),verdictW,stampH);
   int rowsTop=R(38)+summaryH+R(8);
   rowsCard.SetBounds(pad,rowsTop,width,Math.Max(1,footer-rowsTop-R(8)));
   rows.SetBounds(R(2),R(3),Math.Max(1,rowsCard.Width-R(4)),Math.Max(1,rowsCard.Height-R(6)));
   int half=(width-R(8))/2;copy.SetBounds(pad,footer,half,btnH);recheck.SetBounds(pad+half+R(8),footer,width-half-R(8),btnH);
   void LayoutRows() {
    int rowW=Math.Max(1,rows.ClientSize.Width-R(16));
    int y=R(2)+rows.AutoScrollPosition.Y;
    foreach(Control row in rows.Controls){
     if(row.Controls.Count>=5&&row.Controls[4] is RoundPanel detailCard){
      var scroller=detailCard.Tag as DarkScrollTextBox;
      string det=scroller?.Text??"";
      int textW=Math.Max(40,rowW-R(28));
      int measured=TextRenderer.MeasureText(det,layerMetaFont,new Size(textW,int.MaxValue/4),TextFormatFlags.WordBreak|TextFormatFlags.TextBoxControl).Height;
      int boxH=Math.Clamp(measured+R(16),R(38),R(260));
      detailCard.Padding=new Padding(R(8),R(6),R(6),R(6));
      detailCard.SetBounds(0,R(46),rowW,boxH);
      row.SetBounds(R(8),y,rowW,R(48)+boxH+R(6));
      scroller?.ScrollBar?.SyncFromTarget();
     }else{
      row.SetBounds(R(8),y,rowW,R(48));
     }
     y+=row.Height+R(2);
    }
   }
   int prevRowsW=rows.ClientSize.Width;
   LayoutRows();
   if(rows.ClientSize.Width!=prevRowsW)LayoutRows();
  }
  public void SetRunning(bool running){recheck.Enabled=!running;}
  internal void Relabel(){
   title.Text=L.T("Диагностика");close.Text=L.T("Назад");copy.Text=L.T("Копировать");recheck.Text=L.T("Повторить");
   foreach(var button in new[]{close,copy,recheck})button.AccessibleName=button.Text;
   if(report!=null)ShowReport(report,null,!recheck.Enabled);
   else{
    verdict.Text=L.En?"Checking layers…":"Проверяю слои…";
    stamp.Text=L.En?"Read only · Esc to cancel":"Только чтение · Esc — отмена";
    Arrange();
   }
  }
  static Color VerdictInk(DoctorReport value){
   if(value==null)return Theme.Text;
   switch(value.Readiness.State){
    case ReadinessState.Ready:
    case ReadinessState.LikelyReady:return value.HasWarnings?Theme.Amber:Theme.Green;
    case ReadinessState.Off:return Theme.Muted;
    case ReadinessState.Partial:
    case ReadinessState.Degraded:return Theme.Amber;
    case ReadinessState.Failed:return Theme.Red;
    default:return Theme.Muted;
   }
  }
  sealed class ChevronToggle:Surface{
   public bool Expanded;
   public ChevronToggle(){Cursor=Cursors.Hand;TabStop=false;SetStyle(ControlStyles.Selectable,false);}
   protected override void OnPaint(PaintEventArgs e){
    float k=K,sz=10*k;
    Icons.DrawChevron(e.Graphics,new RectangleF((Width-sz)/2f,(Height-sz)/2f,sz,sz),Expanded?Theme.Text:Theme.Muted,Expanded?ChevronDirection.Down:ChevronDirection.Right,1.5f*k);
   }
  }
  public void ShowReport(DoctorReport value,string message,bool running,string focusLayerId=null){
   report=value;
   title.Text=L.T("Диагностика");close.Text=L.T("Назад");copy.Text=L.T("Копировать");recheck.Text=L.T("Повторить");
   foreach(var button in new[]{close,copy,recheck})button.AccessibleName=button.Text;
   verdict.Text=message??value?.Verdict??(L.En?"Checking layers…":"Проверяю слои…");
   verdict.ForeColor=VerdictInk(value);
   summaryCard.Fill=value==null?Theme.Card:value.Readiness.State switch{
    ReadinessState.Ready or ReadinessState.LikelyReady=>value.HasWarnings?Theme.StatusWarnBg:Theme.StatusGoodBg,
    ReadinessState.Partial or ReadinessState.Degraded=>Theme.StatusWarnBg,
    ReadinessState.Failed=>Theme.StatusErrorBg,
    _=>Theme.Card
   };
   stamp.Text=value==null?(L.En?"Read only · Esc to cancel":"Только чтение · Esc — отмена"):(L.En?"Confirmed: ":"Подтверждено: ")+value.Readiness.Confirmed+"/"+value.Readiness.Required+" · "+value.Utc.ToLocalTime().ToString("HH:mm:ss");
   copy.Enabled=value!=null;recheck.Enabled=!running;
   rows.SuspendLayout();while(rows.Controls.Count>0){var c=rows.Controls[0];rows.Controls.RemoveAt(0);c.Dispose();}
   var layers=System.Linq.Enumerable.ToArray(System.Linq.Enumerable.OrderBy(value?.Layers??Array.Empty<DoctorLayer>(),l=>l.Level==DoctorLevel.Fail?0:l.Level==DoctorLevel.Warning?1:l.Level==DoctorLevel.Skipped?2:3));
    // O2-04: contextual entry — expand and scroll to the requested layer (or the first failure).
    string targetId=focusLayerId??value?.FirstFailedId;int targetIdx=-1;
    var toggles=new System.Collections.Generic.List<System.Action>();
   int y=R(2);int rowW=Math.Max(1,rows.ClientSize.Width-R(16));
   for(int idx=0;idx<layers.Length;idx++){
    var layer=layers[idx];bool hasNext=idx+1<layers.Length;
    var row=new Panel{BackColor=Theme.Card,Location=new Point(R(8),y),Size=new Size(rowW,R(48))};
    if(hasNext)row.Paint+=(s,e)=>{var p=(Control)s;using(var pen=new Pen(Theme.Divider))e.Graphics.DrawLine(pen,0,p.Height-1,p.Width,p.Height-1);};
    var name=new Label{Text=DoctorPresentation.NameOf(layer.Id),Font=layerNameFont,ForeColor=Theme.Text,Bounds=new Rectangle(0,R(4),Math.Max(1,rowW-R(108)),R(18)),AutoEllipsis=true,UseMnemonic=false,Anchor=AnchorStyles.Top|AnchorStyles.Left|AnchorStyles.Right};
    var level=new Label{Text=Doctor.Word(layer.Level),ForeColor=DoctorPresentation.LevelInk(layer.Level),Font=layerMetaFont,TextAlign=ContentAlignment.MiddleRight,Bounds=new Rectangle(rowW-R(108),R(4),R(86),R(18)),UseMnemonic=false,Anchor=AnchorStyles.Top|AnchorStyles.Right};
    var summary=new LinkLabel{Text=layer.Summary??"",Font=layerMetaFont,LinkColor=Theme.Muted,ActiveLinkColor=Theme.Text,VisitedLinkColor=Theme.Muted,LinkBehavior=LinkBehavior.HoverUnderline,AutoEllipsis=true,UseMnemonic=false,Bounds=new Rectangle(0,R(23),Math.Max(1,rowW-R(24)),R(20)),Anchor=AnchorStyles.Top|AnchorStyles.Left|AnchorStyles.Right};
    var chev=new ChevronToggle{Bounds=new Rectangle(rowW-R(20),0,R(20),R(48)),Anchor=AnchorStyles.Top|AnchorStyles.Right};
    var observation=layer.Observation;
    string detail=(layer.Detail??layer.Summary??"").Replace("\r\n","\n").Replace("\n","\r\n");
    summary.AccessibleDescription=detail+(observation==null?"":"\r\n"+L.T("Источник: ")+observation.Source);
    void ToggleDetail(){
     bool opening=row.Controls.Count==4;
     if(opening){
      chev.Expanded=true;chev.Invalidate();
      int textW=Math.Max(40,row.Width-R(28));
      int measured=TextRenderer.MeasureText(detail,layerMetaFont,new Size(textW,int.MaxValue/4),TextFormatFlags.WordBreak|TextFormatFlags.TextBoxControl).Height;
      int boxH=Math.Clamp(measured+R(16),R(38),R(260));
      var detailCard=new RoundPanel{Fill=Theme.Field,Border=Theme.Divider,Radius=Theme.RadiusSm,Padding=new Padding(R(8),R(6),R(6),R(6)),Bounds=new Rectangle(0,R(46),row.Width,boxH),Anchor=AnchorStyles.Top|AnchorStyles.Left|AnchorStyles.Right};
      var scroller=new DarkScrollTextBox{Dock=DockStyle.Fill,Font=layerMetaFont,ForeColor=Theme.LogText,BackColor=Theme.Field,ReadOnly=true,WordWrap=true,Text=detail};
      scroller.Box.HandleCreated+=(_,__)=>{Theme.AttachDarkEditMenu(scroller.Box,true);scroller.ScrollBar.SyncFromTarget();};
      detailCard.Tag=scroller;
      detailCard.Controls.Add(scroller);
      row.Controls.Add(detailCard);
      scroller.ScrollBar.SyncFromTarget();
     }else{
      chev.Expanded=false;chev.Invalidate();
      var detailCard=row.Controls[4];
      row.Controls.Remove(detailCard);detailCard.Dispose();
     }
     row.Invalidate();Arrange();
    }
    toggles.Add(ToggleDetail);if(layer.Id==targetId)targetIdx=idx;
     summary.LinkClicked+=(_,__)=>ToggleDetail();
    chev.Click+=(_,__)=>ToggleDetail();
    row.Controls.AddRange(new Control[]{name,level,summary,chev});rows.Controls.Add(row);y+=R(50);
   }
   rows.AutoScrollPosition=Point.Empty;rows.ResumeLayout();Arrange();
    if(targetIdx>=0&&targetIdx<toggles.Count){
     toggles[targetIdx]();
     var targetRow=rows.Controls[targetIdx];
     int maxScroll=Math.Max(0,rows.VerticalScroll.Maximum-rows.ClientSize.Height);
     try{rows.VerticalScroll.Value=Math.Min(Math.Max(0,targetRow.Top),maxScroll);}catch{}
    }
  }
  [System.Runtime.InteropServices.DllImport("uxtheme.dll",CharSet=System.Runtime.InteropServices.CharSet.Unicode)]static extern int SetWindowTheme(IntPtr hwnd,string app,string ids);
 }

 internal static class DoctorPresentation {
  internal static Color LevelInk(DoctorLevel l)=>l==DoctorLevel.Ok?Theme.Green:l==DoctorLevel.Warning?Theme.Amber:l==DoctorLevel.Fail?Theme.Red:Theme.Muted;
  internal static string NameOf(string id)=>id==Doctor.IdNetwork?L.T("Сеть"):id==Doctor.IdJournal?L.T("Журнал и прерванные изменения"):id==Doctor.IdRules?L.T("Свои правила NRPT"):id==Doctor.IdConflicts?L.T("Чужие правила NRPT"):id==Doctor.IdPort53?L.T("Порт 53"):id==Doctor.IdProvider?L.T("Провайдер (DoH)"):id==Doctor.IdAnswers?L.T("Ответы для защищённых доменов"):id==Doctor.IdTls?L.T("TLS"):id==Doctor.IdVpn?L.T("VPN и TUN-адаптеры"):id==Doctor.IdBrowser?L.T("Secure DNS браузера"):id==Doctor.IdPatcher?L.T("Патчер"):id;
 }
}
