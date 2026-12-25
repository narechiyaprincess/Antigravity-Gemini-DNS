using System;
using System.Collections.Generic;
using System.ComponentModel;
using System.Diagnostics;
using System.Drawing;
using System.Drawing.Drawing2D;
using System.Linq;
using System.Runtime.InteropServices;
using System.Threading;
using System.Threading.Tasks;
using System.Windows.Forms;

namespace AGDNS {
 public sealed partial class MainForm {
  LogoBox infoLogo;
  Label infoTitle,infoSubtitle,versionLabel,infoText;
  Label updateStatusTitle,updateStatusSub;
  UpdateStatusIcon updateStatusIcon;
  UpdateProgressBar updateProgressBar;
  LinkLabel updateDetailsLink,updateInstallLink,updateOpenLink,updateCancelLink;
  PillButton updateCheckBtn;
  Label changelogSectionLabel,changelogDateLabel,changelogSummaryLabel;
  ChangelogEntryRow changelogOpenRow;
  Panel changelogPanel;
  Label changelogScreenTitle,changelogScreenMeta;
  readonly PillButton changelogBackBtn=new PillButton();
  Panel changelogHost;
  RichTextBox changelogBox;
  DarkVScrollBar changelogScroll;
  int changelogHeaderDividerY;
  InfoLinkRow githubLinkRow,newsLinkRow;
  Label infoAuthorLabel;
  Rectangle infoCardUpdateRect;
  int infoLinksDividerY;
  readonly ToolTip infoTip=Theme.CreateToolTip(6000);
  string infoLayoutKey;int infoLayoutNeed;bool infoLayoutReentering;
  UpdateCheckResult updateState=new UpdateCheckResult{State=UpdateState.NotChecked,CurrentVersion=AppInfo.Version};
  CancellationTokenSource updateCts;
  Task<UpdateCheckResult> activeUpdateTask;
  int updateCheckGeneration;
  string activeUpdateChannel="";
  bool updateChecking,updateInstalling,updateLaunching;
  string updateInstallStage="",updateInstallSub="";
  string dismissedUpdateVersion="";

  bool ShouldShowUpdateBanner{
   get{
    if(AnyOverlayVisible)return false;
    // TabInfo already shows the dedicated Updates card (install/details/progress/cancel).
    if(nav!=null&&nav.Selected==TabInfo)return false;
    // Only show the floating bottom banner on working tabs while an update is actively installing;
    // when an update is merely available, the subtle pulsing dot and tooltip on the Info tab notify the user cleanly.
    if(updateInstalling){
     string curVer=updateState?.LatestVersion??"";
     if(!string.IsNullOrEmpty(curVer)&&string.Equals(dismissedUpdateVersion,curVer,StringComparison.OrdinalIgnoreCase))return false;
     return true;
    }
    return false;
   }
  }

  void DismissUpdateBanner(){
   dismissedUpdateVersion=updateState?.LatestVersion??"";
   RenderUpdateState();
   if(IsHandleCreated)FitServiceViewport();else LayoutInfo();
  }

  void CancelUpdateOperation(){
   if(updateChecking||updateInstalling)updateCts?.Cancel();
  }

  void CancelPendingUpdateCheck(){
   updateCheckGeneration++;
   activeUpdateChannel="";
   activeUpdateTask=null;
   updateChecking=false;
   try{updateCts?.Cancel();}catch{}
  }

  static string BuildPlatformLabel() {
   string arch=RuntimeInformation.ProcessArchitecture.ToString().ToLowerInvariant();
   return L.T("Версия")+" "+AppInfo.Version+"  ·  Windows "+arch+"  ·  MIT";
  }

  void BuildInfo(Panel pg) {
   // 1. Open app identity hero (no enclosing decorative box)
   infoLogo=new LogoBox{TabStop=false,Active=true};pg.Controls.Add(infoLogo);
   infoTitle=MakeLabel("AGDNS",Theme.Text,Theme.F(14.5f,true),Rectangle.Empty,ContentAlignment.MiddleLeft);infoTitle.UseMnemonic=false;pg.Controls.Add(infoTitle);
   infoSubtitle=MakeLabel("Antigravity · Gemini DNS",Theme.TextSub,Theme.F(8.75f),Rectangle.Empty,ContentAlignment.MiddleLeft);infoSubtitle.UseMnemonic=false;pg.Controls.Add(infoSubtitle);
   versionLabel=MakeLabel(BuildPlatformLabel(),Theme.Muted,Theme.F(7.75f),Rectangle.Empty,ContentAlignment.MiddleLeft);versionLabel.UseMnemonic=false;pg.Controls.Add(versionLabel);
   infoText=MakeLabel(InfoTextFor(ScopeNow),Theme.TextSub,Theme.F(8.25f),Rectangle.Empty);infoText.UseMnemonic=false;pg.Controls.Add(infoText);

   // 2. Functional updates surface
   updateStatusIcon=new UpdateStatusIcon{TabStop=false};pg.Controls.Add(updateStatusIcon);
   updateStatusTitle=MakeLabel("",Theme.Text,Theme.F(9f,true),Rectangle.Empty,ContentAlignment.MiddleLeft);updateStatusTitle.UseMnemonic=false;updateStatusTitle.AutoEllipsis=true;pg.Controls.Add(updateStatusTitle);
   updateStatusSub=MakeLabel("",Theme.Muted,Theme.F(7.75f),Rectangle.Empty);updateStatusSub.UseMnemonic=false;pg.Controls.Add(updateStatusSub);
   updateProgressBar=new UpdateProgressBar{Visible=false};pg.Controls.Add(updateProgressBar);
   updateDetailsLink=new LinkLabel{
    Text=L.T("Подробнее…"),
    AutoSize=false,
    TextAlign=ContentAlignment.MiddleLeft,
    LinkColor=Theme.StatusInfo,
    ActiveLinkColor=Theme.Text,
    VisitedLinkColor=Theme.StatusInfo,
    LinkBehavior=LinkBehavior.HoverUnderline,
    BackColor=Color.Transparent,
    Font=Theme.FontSecondary(true),
    UseMnemonic=false,
    Visible=false
   };
   updateDetailsLink.LinkClicked+=(_,__)=>ShowUpdateDetailsDialog();
   pg.Controls.Add(updateDetailsLink);
   updateInstallLink=new LinkLabel{
    Text=L.T("Скачать и установить"),
    AutoSize=false,
    TextAlign=ContentAlignment.MiddleLeft,
    LinkColor=Theme.Green,
    ActiveLinkColor=Theme.Green,
    VisitedLinkColor=Theme.Green,
    LinkBehavior=LinkBehavior.HoverUnderline,
    BackColor=Color.Transparent,
    Font=Theme.FontSecondary(true),
    UseMnemonic=false,
    Visible=false
   };
   updateInstallLink.LinkClicked+=async(_,__)=>{try{await InstallUpdateAsync();}catch(Exception ex){if(!IsDisposed)Log("Ошибка: "+ex.Message);}};
   pg.Controls.Add(updateInstallLink);
   updateOpenLink=new LinkLabel{
    Text=L.T("Открыть релиз")+" ↗",
    AutoSize=false,
    TextAlign=ContentAlignment.MiddleLeft,
    LinkColor=Theme.AccentHover,
    ActiveLinkColor=Theme.Accent,
    VisitedLinkColor=Theme.AccentHover,
    LinkBehavior=LinkBehavior.HoverUnderline,
    BackColor=Color.Transparent,
    Font=Theme.FontSecondary(true),
    UseMnemonic=false,
    Visible=false
   };
   updateOpenLink.LinkClicked+=(_,__)=>OpenUrl(UpdateChecker.SafeReleaseUrl(updateState?.ReleaseUrl,updateState?.Channel));
   pg.Controls.Add(updateOpenLink);
   updateCancelLink=new LinkLabel{
    Text=L.T("Отмена"),
    AutoSize=false,
    TextAlign=ContentAlignment.MiddleLeft,
    LinkColor=Theme.Muted,
    ActiveLinkColor=Theme.Text,
    VisitedLinkColor=Theme.Muted,
    LinkBehavior=LinkBehavior.HoverUnderline,
    BackColor=Color.Transparent,
    Font=Theme.FontSecondary(true),
    UseMnemonic=false,
    Visible=false
   };
   updateCancelLink.LinkClicked+=(_,__)=>CancelUpdateOperation();
   pg.Controls.Add(updateCancelLink);

   updateBanner.InstallClicked+=async(_,__)=>{try{await InstallUpdateAsync();}catch(Exception ex){if(!IsDisposed)Log("Ошибка: "+ex.Message);}};
   updateBanner.NotesClicked+=(_,__)=>ShowUpdateDetailsDialog();
   updateBanner.DismissClicked+=(_,__)=>DismissUpdateBanner();
   updateBanner.CancelClicked+=(_,__)=>CancelUpdateOperation();

   updateCheckBtn=new PillButton{Icon=IconKind.Refresh,Text="",Fill=Theme.Raised,ForeColor=Theme.Text,AccessibleName=L.T("Проверить обновления")};
   updateCheckBtn.Click+=async(_,__)=>{try{await CheckUpdatesManualAsync();}catch(Exception ex){if(!IsDisposed)Log("Ошибка: "+ex.Message);}};
   infoTip.SetToolTip(updateCheckBtn,L.T("Проверить обновления"));
   pg.Controls.Add(updateCheckBtn);

   // 3. Current-version summary + trigger for dedicated full offline changelog screen (zero nested scroll on About page)
   changelogSectionLabel=MakeLabel(L.F("ЧТО НОВОГО В {0}",AppInfo.Version),Theme.Muted,Theme.F(7.5f,true),Rectangle.Empty,ContentAlignment.MiddleLeft);
   changelogSectionLabel.UseMnemonic=false;pg.Controls.Add(changelogSectionLabel);
   changelogDateLabel=MakeLabel(AppChangelog.ReleaseDate,Theme.MutedDim,Theme.F(7.5f),Rectangle.Empty,ContentAlignment.MiddleRight);
   changelogDateLabel.UseMnemonic=false;pg.Controls.Add(changelogDateLabel);
   changelogSummaryLabel=MakeLabel(AppChangelog.CurrentSummary(),Theme.TextSub,Theme.F(8f),Rectangle.Empty);
   changelogSummaryLabel.UseMnemonic=false;pg.Controls.Add(changelogSummaryLabel);

   changelogOpenRow=new ChangelogEntryRow{Text=L.T("Полная история изменений"),Badge="v1.2.0 – v"+AppInfo.Version};
   changelogOpenRow.Click+=(_,__)=>ShowChangelogScreen();
   infoTip.SetToolTip(changelogOpenRow,L.T("Открыть полную историю изменений"));
   pg.Controls.Add(changelogOpenRow);

   // 4. Spacious external link rows (GitHub & Telegram)
   githubLinkRow=new InfoLinkRow{
    MarkKind=InfoLinkRow.Mark.GitHub,
    Text="GitHub",
    Subtitle=L.T("Исходный код и релизы")
   };
   githubLinkRow.Click+=(_,__)=>OpenUrl(UpdateChecker.RepoUrl);
   pg.Controls.Add(githubLinkRow);

   newsLinkRow=new InfoLinkRow{
    MarkKind=InfoLinkRow.Mark.Telegram,
    Text=L.T("Новости и проекты"),
    Subtitle="Telegram · Sexelysium"
   };
   newsLinkRow.Click+=(_,__)=>OpenUrl(UpdateChecker.TelegramNewsUrl);
   pg.Controls.Add(newsLinkRow);

   // 5. Integrated developer signature
   infoAuthorLabel=MakeLabel(L.T("Разработано ")+Credit,Theme.MutedDim,Theme.F(7.5f),Rectangle.Empty,ContentAlignment.MiddleCenter);
   infoAuthorLabel.UseMnemonic=false;
   pg.Controls.Add(infoAuthorLabel);

   pg.Paint+=PaintInfoCards;
   pg.Scroll+=(_,__)=>pg.Invalidate();
   pg.MouseWheel+=(_,__)=>pg.Invalidate();
   pg.Disposed+=(_,__)=>infoTip.Dispose();

   BuildChangelogScreen();

   updateState=UpdateChecker.FromCache(settings,AppInfo.Version);
   if(updateState.State==UpdateState.UpToDate||updateState.State==UpdateState.UpdateAvailable||updateState.State==UpdateState.AheadOfRelease)lastConfirmedUpdate=updateState;
   nav.UpdateAvailable=updateState.State==UpdateState.UpdateAvailable;
   RenderUpdateState();
   LayoutInfo();
  }

  void BuildChangelogScreen() {
   changelogPanel=new DoubleBufferedPanel{BackColor=Theme.Bg,Visible=false};
   changelogPanel.HandleCreated+=(sender,__)=>{try{SetWindowTheme(((Control)sender).Handle,"DarkMode_Explorer",null);}catch{}};
   changelogPanel.ClientSizeChanged+=(_,__)=>LayoutChangelogScreen();
   changelogPanel.Paint+=(sender,e)=>{
    var c=(Control)sender;
    if(changelogHeaderDividerY>0){
     int inset=(int)Math.Round(18*LayoutScale);
     using var dp=new Pen(Theme.Divider,1f);
     e.Graphics.DrawLine(dp,inset,changelogHeaderDividerY,Math.Max(inset,c.ClientSize.Width-inset),changelogHeaderDividerY);
    }
    if(!WindowsCapabilities.SupportsDwmBorderColor){
     using var pen=new Pen(Theme.Line,1f);
     e.Graphics.DrawLine(pen,0,0,0,c.Height-1);
     e.Graphics.DrawLine(pen,c.Width-1,0,c.Width-1,c.Height-1);
    }
   };
   Controls.Add(changelogPanel);

   changelogScreenTitle=MakeLabel(L.T("История изменений"),Theme.Text,Theme.FontPageTitle(),Rectangle.Empty,ContentAlignment.MiddleLeft);
   changelogScreenTitle.UseMnemonic=false;
   changelogPanel.Controls.Add(changelogScreenTitle);
   changelogScreenMeta=MakeLabel("AGDNS "+AppInfo.Version+"  ·  "+L.T("офлайн"),Theme.MutedDim,Theme.F(7.75f),Rectangle.Empty,ContentAlignment.MiddleLeft);
   changelogScreenMeta.UseMnemonic=false;
   changelogPanel.Controls.Add(changelogScreenMeta);
   Btn(changelogPanel,changelogBackBtn,L.T("Назад"),new Rectangle(W-18-88,10,88,28),Theme.Raised,CloseChangelogScreen);
   changelogBackBtn.Icon=IconKind.Back;changelogBackBtn.Font=Theme.FontSupport(true);changelogBackBtn.ForeColor=Theme.Text;

   changelogHost=new Panel{BackColor=Theme.Bg};
   changelogBox=new RichTextBox{
    Multiline=true,
    ReadOnly=true,
    BorderStyle=BorderStyle.None,
    ScrollBars=RichTextBoxScrollBars.None,
    DetectUrls=false,
    WordWrap=true,
    BackColor=Theme.Bg,
    ForeColor=Theme.LogText,
    Font=Theme.FontSupport(),
    AccessibleName=L.T("История изменений")
   };
   changelogScroll=DarkVScrollBar.Attach(changelogBox);
   changelogScroll.SmoothPixelScroll=true;
   changelogScroll.WheelPixelsPerNotch=26f;
   changelogScroll.VisibleChanged+=(_,__)=>LayoutChangelogInner();
   changelogBox.HandleCreated+=(_,__)=>{
    Theme.AttachDarkEditMenu(changelogBox,true);
    PopulateChangelogBox();
    changelogScroll.ScrollToTop();
   };
   changelogBox.Resize+=(_,__)=>changelogScroll.SyncFromTarget();
   changelogHost.Controls.Add(changelogBox);
   changelogHost.Controls.Add(changelogScroll);
   PopulateChangelogBox();
   changelogPanel.Controls.Add(changelogHost);
  }

  void ShowChangelogScreen() {
   if(changelogPanel==null||IsDisposed||Disposing)return;
   if(diagnosticPanel!=null){doctorCts?.Cancel();diagnosticPanel.Visible=false;}
   if(logsPanel!=null)logsPanel.Visible=false;
   if(detailsPanel!=null)detailsPanel.Visible=false;
   if(browserPanel!=null)CloseBrowserPanel(false);
   changelogPanel.Visible=true;
   ScalePageFonts();
   FitChangelogScreen();
   LayoutChangelogScreen();
   PopulateChangelogBox();
   changelogPanel.BringToFront();
   changelogScroll?.ScrollToTop();
   EnterOverlayFocus(changelogBackBtn);
  }

  void CloseChangelogScreen() {
   if(changelogPanel==null||!changelogPanel.Visible)return;
   changelogPanel.Visible=false;
   LeaveOverlayFocus();
  }

  void FitChangelogScreen() {
   if(changelogPanel==null||!IsHandleCreated)return;
   int top=(int)Math.Round(ChromeH*LayoutScale);
   changelogPanel.SetBounds(0,top,nav.Width,Math.Max(1,nav.Top-top));
  }

  void LayoutChangelogScreen() {
   if(changelogPanel==null||changelogHost==null)return;
   float s=LayoutScale;int R(float v)=>(int)Math.Round(v*s);
   int availW=Math.Max(1,changelogPanel.ClientSize.Width);
   int availH=Math.Max(1,changelogPanel.ClientSize.Height);
   int padX=R(18),topPad=R(12);
   int backW=Math.Min(Math.Max(1,availW-2*padX),Math.Max(R(96),changelogBackBtn.CompactWidth())),backH=R(28);
   int titleW=Math.Max(1,availW-2*padX-backW-R(10));
   int titleH=Math.Max(R(22),changelogScreenTitle.GetPreferredSize(Size.Empty).Height);
   int metaH=Math.Max(R(15),changelogScreenMeta.GetPreferredSize(Size.Empty).Height);
   int headerH=titleH+R(2)+metaH;

   changelogScreenTitle.SetBounds(padX,topPad,titleW,titleH);
   changelogScreenMeta.SetBounds(padX,topPad+titleH+R(2),titleW,metaH);
   changelogBackBtn.SetBounds(Math.Max(padX,availW-padX-backW),topPad+Math.Max(0,(headerH-backH)/2),backW,backH);
   changelogHeaderDividerY=topPad+headerH+R(12);

   int bodyTop=changelogHeaderDividerY+R(10);
   int bodyBot=Math.Max(bodyTop+R(40),availH-R(10));
   changelogHost.SetBounds(padX,bodyTop,Math.Max(1,availW-2*padX),Math.Max(1,bodyBot-bodyTop));
   LayoutChangelogInner();
   changelogScroll?.SyncFromTarget();
   changelogPanel.Invalidate();
  }

  void PopulateChangelogBox() {
   if(changelogBox==null||changelogBox.IsDisposed)return;
   changelogBox.AccessibleName=L.T("История изменений");
   IReadOnlyList<ReleaseNoteBlock> blocks=null;
   try{blocks=AppChangelog.CurrentBlocks();}catch{blocks=null;}
   ReleaseNotesFormatter.RenderToRichTextBox(changelogBox,blocks,8.5f,L.T("История изменений недоступна."),LayoutScale);
   changelogScroll?.ScrollToTop();
  }

  void LayoutChangelogInner() {
   if(changelogHost==null||changelogBox==null||changelogScroll==null)return;
   float s=LayoutScale;int R(float v)=>(int)Math.Round(v*s);
   int padY=R(4);
   int sbW=changelogScroll.Visible?R(10):0;
   int sbGap=changelogScroll.Visible?R(6):0;
   changelogBox.SetBounds(0,padY,Math.Max(1,changelogHost.Width-sbW-sbGap),Math.Max(1,changelogHost.Height-2*padY));
   changelogScroll.SetBounds(Math.Max(0,changelogHost.Width-sbW),padY,Math.Max(1,sbW),Math.Max(1,changelogHost.Height-2*padY));
  }

  void PaintInfoCards(object sender,PaintEventArgs e) {
   var g=e.Graphics;g.SmoothingMode=SmoothingMode.AntiAlias;
   var page=pages[TabInfo];
   int sy=page!=null?page.AutoScrollPosition.Y:0;
   float k=LayoutScale,rad=Theme.SurfaceRadius*k;

   // Single functional card for the Updates status & actions block
   if(infoCardUpdateRect.Width>2&&infoCardUpdateRect.Height>2){
    var r=new Rectangle(infoCardUpdateRect.X,infoCardUpdateRect.Y+sy,infoCardUpdateRect.Width,infoCardUpdateRect.Height);
    var rf=new RectangleF(r.X,r.Y,r.Width-1,r.Height-1);
    Color updBorder=updateInstalling?Theme.SegmentRim:updateState?.State switch{
     UpdateState.UpdateAvailable=>Theme.SegmentRim,
     UpdateState.Error=>Theme.Mix(Theme.Divider,Theme.Amber,0.45f),
     _=>Theme.Divider
    };
    using var p=Theme.Round(rf,rad);
    using(var b=new SolidBrush(Theme.Card))g.FillPath(b,p);
    using var pen=new Pen(updBorder,1f);
    g.DrawPath(pen,p);
   }

   // Subtle hairline divider between Version Summary and External Links
   if(infoLinksDividerY>0&&page!=null){
    int pad=(int)Math.Round(16*k);
    int divY=infoLinksDividerY+sy;
    int right=Math.Max(pad,page.ClientSize.Width-pad);
    using var dp=new Pen(Theme.Divider,1f);
    g.DrawLine(dp,pad,divY,right,divY);
   }
  }

  void RelabelInfoPage() {
   if(infoTitle==null)return;
   versionLabel.Text=BuildPlatformLabel();
   infoText.Text=InfoTextFor(ScopeNow);
   updateDetailsLink.Text=L.T("Подробнее…");
   updateInstallLink.Text=L.T("Скачать и установить");
   updateOpenLink.Text=L.T("Открыть релиз")+" ↗";
   if(updateCancelLink!=null)updateCancelLink.Text=L.T("Отмена");
   updateBanner?.Relabel();
   updateCheckBtn.AccessibleName=L.T("Проверить обновления");
   infoTip.SetToolTip(updateCheckBtn,L.T("Проверить обновления"));
   changelogSectionLabel.Text=L.F("ЧТО НОВОГО В {0}",AppInfo.Version);
   changelogDateLabel.Text=AppChangelog.ReleaseDate;
   changelogSummaryLabel.Text=AppChangelog.CurrentSummary();
   changelogOpenRow.Text=L.T("Полная история изменений");
   infoTip.SetToolTip(changelogOpenRow,L.T("Открыть полную историю изменений"));
   if(changelogScreenTitle!=null)changelogScreenTitle.Text=L.T("История изменений");
   if(changelogScreenMeta!=null)changelogScreenMeta.Text="AGDNS "+AppInfo.Version+"  ·  "+L.T("офлайн");
   if(changelogBackBtn!=null)changelogBackBtn.Text=L.T("Назад");
   PopulateChangelogBox();
   githubLinkRow.Subtitle=L.T("Исходный код и релизы");
   newsLinkRow.Text=L.T("Новости и проекты");
   infoAuthorLabel.Text=L.T("Разработано ")+Credit;
   RenderUpdateState();
   infoLayoutKey=null;
   LayoutInfo();
   if(changelogPanel!=null&&changelogPanel.Visible)LayoutChangelogScreen();
  }

#if TESTS
  internal bool ChangelogScreenVisibleForTest=>changelogPanel!=null&&changelogPanel.Visible&&changelogBox!=null&&changelogBox.TextLength>0;
  internal bool ChangelogSummaryVisibleForTest=>changelogSummaryLabel!=null&&changelogSummaryLabel.Visible&&!string.IsNullOrWhiteSpace(changelogSummaryLabel.Text);
  internal string ChangelogSummaryTextForTest=>changelogSummaryLabel?.Text??"";
  internal string ChangelogTextForTest=>changelogBox?.Text??"";
  internal bool HasNestedScrollOnInfoTabForTest=>pages[TabInfo].Controls.OfType<RichTextBox>().Any()||pages[TabInfo].Controls.OfType<DarkVScrollBar>().Any();
  internal bool UpdateDetailsLinkVisibleForTest=>updateDetailsLink!=null&&updateDetailsLink.Visible;
  internal bool UpdateInstallLinkVisibleForTest=>updateInstallLink!=null&&updateInstallLink.Visible;
  internal bool UpdateOpenLinkVisibleForTest=>updateOpenLink!=null&&updateOpenLink.Visible;
  internal UpdateBanner UpdateBannerForTest=>updateBanner;
  internal string DismissedUpdateVersionForTest=>dismissedUpdateVersion;
  internal void DismissUpdateBannerForTest()=>DismissUpdateBanner();
  internal string SettingsChannelForTest=>settings.Channel;
  internal string SettingsUpdateETagForTest=>settings.LastUpdateETag;
  internal static Action<string> OpenUrlHookForTest;
  internal System.Net.Http.HttpMessageHandler UpdateCheckHandlerForTest;
  internal System.Net.Http.HttpMessageHandler UpdateDownloadHandlerForTest;
  internal Func<string,bool> UpdateConfirmHookForTest;
  internal Func<string> UpdateSaveDestinationHookForTest;
  internal string UpdateCurrentExePathForTest;
  internal Func<string,CancellationToken,Task<string>> UpdateVersionProbeForTest;
  internal string UpdateStagingRootForTest;
  internal bool UpdateLaunchApplySuppressedForTest;
  internal int UpdateLaunchApplyCallsForTest;
  internal Task TriggerInstallUpdateForTestAsync()=>InstallUpdateAsync();
  internal Task TriggerUpdateCheckForTestAsync(bool isManual=true)=>RunUpdateCheckAsync(isManual);
  internal Rectangle InfoTitleBoundsForTest=>infoTitle?.Bounds??Rectangle.Empty;
  internal Rectangle InfoSubtitleBoundsForTest=>infoSubtitle?.Bounds??Rectangle.Empty;
  internal Rectangle InfoLogoBoundsForTest=>infoLogo?.Bounds??Rectangle.Empty;
  internal bool InfoTitleFitsSingleLineForTest{
   get{
    if(infoTitle==null)return false;
    var pref=infoTitle.GetPreferredSize(Size.Empty);
    int gdiW=TextRenderer.MeasureText(infoTitle.Text??"",infoTitle.Font,Size.Empty,TextFormatFlags.SingleLine).Width;
    int wrappedH=infoTitle.GetPreferredSize(new Size(Math.Max(1,infoTitle.Width),0)).Height;
    return infoTitle.Width>=Math.Max(pref.Width,gdiW)&&wrappedH<=pref.Height+2&&infoTitle.Height>=pref.Height;
   }
  }
  internal DarkVScrollBar ChangelogScrollForTest=>changelogScroll;
  internal RichTextBox ChangelogBoxForTest=>changelogBox;
  internal void OpenChangelogForTest()=>ShowChangelogScreen();
  internal void CloseChangelogForTest()=>CloseChangelogScreen();

  internal void SetUpdateStateForTest(UpdateCheckResult state) {
   updateState=state??new UpdateCheckResult{State=UpdateState.NotChecked,CurrentVersion=AppInfo.Version};
   if(updateState.State==UpdateState.UpToDate||updateState.State==UpdateState.UpdateAvailable||updateState.State==UpdateState.AheadOfRelease)lastConfirmedUpdate=updateState;
   if(updateState.State==UpdateState.UpdateAvailable&&!string.Equals(dismissedUpdateVersion,updateState.LatestVersion,StringComparison.OrdinalIgnoreCase))dismissedUpdateVersion="";
   updateChecking=updateState.State==UpdateState.Checking;
   updateInstalling=false;updateInstallStage="";updateInstallSub="";
   nav.UpdateAvailable=updateState.State==UpdateState.UpdateAvailable||(updateState.State==UpdateState.Error&&lastConfirmedUpdate?.State==UpdateState.UpdateAvailable);
   RenderUpdateState();
   if(IsHandleCreated)FitServiceViewport();else LayoutInfo();
  }
  internal void SetUpdateInstallingForTest(string stage,string sub,float progress){
   updateInstalling=true;
   updateChecking=false;
   updateInstallStage=stage??"";
   updateInstallSub=sub??"";
   updateProgressBar.Progress=progress;
   RenderUpdateState();
   if(IsHandleCreated)FitServiceViewport();else LayoutInfo();
  }
  internal UpdateDetailsDialog CreateUpdateDetailsDialogForTest() {
   if(IsDisposed||Disposing||updateState==null)return null;
   bool canSwitchStable=updateState.CanSwitchToStable&&settings.UpdateChannel==UpdateChecker.ChannelStable;
   if(updateState.State!=UpdateState.UpdateAvailable&&!canSwitchStable)return null;
   return new UpdateDetailsDialog(updateState,!UpdateRestartBlocked&&!updateChecking&&!updateInstalling);
  }
#endif

  async Task CheckUpdatesOnLaunchAsync() {
   if(!windowSession.Interactive||!UpdateChecker.ShouldCheckOnLaunch(settings,DateTime.UtcNow))return;
   await RunUpdateCheckAsync(isManual:false);
  }

  async Task CheckUpdatesPeriodicAsync() {
   if(!windowSession.Interactive||IsDisposed||Disposing)return;
   if(!UpdateChecker.ShouldAutoCheck(settings,DateTime.UtcNow,AppInfo.Version))return;
   await RunUpdateCheckAsync(isManual:false);
  }

  async Task CheckUpdatesManualAsync() {
   if(updateInstalling)return;
   await RunUpdateCheckAsync(isManual:true);
  }

  void ShowUpdateDetailsDialog() {
   if(IsDisposed||Disposing||updateState==null)return;
   bool canSwitchStable=updateState.CanSwitchToStable&&settings.UpdateChannel==UpdateChecker.ChannelStable;
   if(updateState.State!=UpdateState.UpdateAvailable&&!canSwitchStable)return;
   using var dlg=new UpdateDetailsDialog(updateState,!UpdateRestartBlocked&&!updateChecking&&!updateInstalling);
   if(dlg.ShowDialog(this)==DialogResult.Yes&&!IsDisposed&&!Disposing) {
    _=InstallUpdateAsync();
   }
  }

  UpdateCheckResult lastConfirmedUpdate;
  async Task RunUpdateCheckAsync(bool isManual) {
   if(updateInstalling||IsDisposed||Disposing)return;
   const string requestedChannel=UpdateChecker.ChannelStable;
   if(activeUpdateTask!=null&&!activeUpdateTask.IsCompleted&&string.Equals(activeUpdateChannel,requestedChannel,StringComparison.OrdinalIgnoreCase)) {
    try{await activeUpdateTask;}catch{}
    return;
   }
   int checkGen=++updateCheckGeneration;
   activeUpdateChannel=requestedChannel;
   var cachedFallback=UpdateChecker.FromCache(settings,AppInfo.Version);
   if(lastConfirmedUpdate==null&&(cachedFallback.State==UpdateState.UpToDate||cachedFallback.State==UpdateState.UpdateAvailable||cachedFallback.State==UpdateState.AheadOfRelease)) {
    lastConfirmedUpdate=cachedFallback;
   }
   updateChecking=true;
   updateState=new UpdateCheckResult{State=UpdateState.Checking,CurrentVersion=AppInfo.Version,Channel=requestedChannel};
   RenderUpdateState();
   if(IsHandleCreated)FitServiceViewport(allTabs:false);else LayoutInfo();
   updateCts?.Cancel();updateCts?.Dispose();
   updateCts=CancellationTokenSource.CreateLinkedTokenSource(lifeCts.Token);
   var token=updateCts.Token;
   try {
    var cached=lastConfirmedUpdate??(cachedFallback.State!=UpdateState.NotChecked?cachedFallback:null);
    System.Net.Http.HttpMessageHandler checkHandler=null;
#if TESTS
    checkHandler=UpdateCheckHandlerForTest;
#endif
    string savedCacheCh=string.IsNullOrWhiteSpace(settings.LastUpdateChannel)?UpdateChecker.ChannelStable:UpdateChecker.NormalizeChannel(settings.LastUpdateChannel);
    string sendETag=string.Equals(savedCacheCh,requestedChannel,StringComparison.OrdinalIgnoreCase)?settings.LastUpdateETag:null;
    var task=UpdateChecker.CheckSingleFlightAsync(AppInfo.Version,token,handlerOverride:checkHandler,ifNoneMatch:sendETag,cachedOnNotModified:cached,channel:requestedChannel);
    activeUpdateTask=task;
    var result=await task;
    if(IsDisposed||Disposing||token.IsCancellationRequested||checkGen!=updateCheckGeneration||settings.UpdateChannel!=requestedChannel)return;
    if(result.State==UpdateState.UpToDate||result.State==UpdateState.UpdateAvailable||result.State==UpdateState.AheadOfRelease) {
     lastConfirmedUpdate=result;
     settings.LastUpdateCheckUtc=(result.CheckedUtc??DateTime.UtcNow).ToString("o");
     settings.LastUpdateLatestVersion=result.LatestVersion??"";
     settings.LastUpdateReleaseUrl=result.ReleaseUrl??"";
     settings.LastUpdateAssetName=result.AssetName??"";
     settings.LastUpdateAssetUrl=result.AssetUrl??"";
     settings.LastUpdateAssetSize=result.AssetSize;
     settings.LastUpdateAssetDigestSha256=result.AssetDigestSha256??"";
     settings.LastUpdateChecksumName=result.ChecksumAssetName??"";
     settings.LastUpdateChecksumUrl=result.ChecksumAssetUrl??"";
     settings.LastUpdateETag=result.ETag??"";
     settings.LastUpdateReleaseName=result.ReleaseName??"";
     settings.LastUpdateReleaseNotes=result.ReleaseNotes??"";
     settings.LastUpdatePublishedUtc=result.PublishedUtc??"";
     settings.LastUpdateChannel=requestedChannel;
     settings.LastUpdateIsPrerelease=result.IsPrerelease;
     settings.LastUpdateRateLimitResetUtc="";
     SaveSettings();
     updateState=result;
     if(result.State==UpdateState.UpdateAvailable&&!string.Equals(dismissedUpdateVersion,result.LatestVersion,StringComparison.OrdinalIgnoreCase))dismissedUpdateVersion="";
    } else if(result.State==UpdateState.Error) {
     if(result.ErrorCode=="RATE_LIMIT"&&!string.IsNullOrWhiteSpace(result.RateLimitResetUtc)) {
      settings.LastUpdateRateLimitResetUtc=result.RateLimitResetUtc;
      SaveSettings();
     }
     updateState=!isManual&&lastConfirmedUpdate!=null?lastConfirmedUpdate:result;
    } else {
     updateState=result;
    }
    nav.UpdateAvailable=updateState.State==UpdateState.UpdateAvailable||(updateState.State==UpdateState.Error&&lastConfirmedUpdate?.State==UpdateState.UpdateAvailable);
    if(updateState.State==UpdateState.UpdateAvailable&&!string.IsNullOrWhiteSpace(updateState.LatestVersion)&&
       !string.Equals(settings.LastNotifiedUpdateVersion,updateState.LatestVersion,StringComparison.OrdinalIgnoreCase)) {
     settings.LastNotifiedUpdateVersion=updateState.LatestVersion;
     SaveSettings();
     if(Visible&&WindowState!=FormWindowState.Minimized) {
      if(!updateState.CanSelfUpdate)
       updateToast.ShowToast(L.F("Доступна версия {0}",updateState.LatestVersion),Theme.AccentHover,4500);
     } else if(settings.Notify&&tray!=null&&windowSession.Interactive) {
      updateBalloonPending=true;
      try{tray.ShowBalloonTip(5000,"AGDNS",L.F("Доступно обновление AGDNS {0} — нажмите, чтобы открыть",updateState.LatestVersion),ToolTipIcon.Info);}catch{}
     }
    }
   }catch(OperationCanceledException){
    if(!IsDisposed&&!Disposing&&checkGen==updateCheckGeneration)
     updateState=lastConfirmedUpdate??new UpdateCheckResult{State=UpdateState.NotChecked,CurrentVersion=AppInfo.Version,Channel=requestedChannel};
   }catch{
    if(!IsDisposed&&!Disposing&&checkGen==updateCheckGeneration){
     updateState=!isManual&&lastConfirmedUpdate!=null?lastConfirmedUpdate:new UpdateCheckResult{State=UpdateState.Error,CurrentVersion=AppInfo.Version,ErrorCode="UNKNOWN"};
     nav.UpdateAvailable=lastConfirmedUpdate?.State==UpdateState.UpdateAvailable;
    }
   }finally{
    if(checkGen==updateCheckGeneration){
     activeUpdateTask=null;
     activeUpdateChannel="";
     updateChecking=false;
     if(!IsDisposed&&!Disposing){
      RenderUpdateState();
      if(IsHandleCreated)FitServiceViewport();else LayoutInfo();
     }
    }
   }
  }

  internal static bool IsUpdateRestartBlocked(bool busy,bool benchRunning,bool elevatedBusy,bool patchWriteBusy,bool recoveryNeeded,PendingElevation.State dnsPending,PatcherPendingLatch.LatchState patchPending,bool startupPending=false)=>
   busy||benchRunning||elevatedBusy||patchWriteBusy||recoveryNeeded||dnsPending!=PendingElevation.State.None||patchPending!=PatcherPendingLatch.LatchState.None||startupPending;

  bool UpdateRestartBlocked=>IsUpdateRestartBlocked(
   busy,benchRunning,elevatedBusy,PatchWriteBusy,recoveryNeeded,
   windowSession.Interactive?PendingElevation.Inspect():PendingElevation.State.None,
   windowSession.Interactive?PatcherPendingLatch.Inspect():PatcherPendingLatch.LatchState.None,
   windowSession.Interactive&&StartupProtocol.HasUnresolvedPending());

  void FailInstallUpdate(UpdateCheckResult targetRelease,string errorCode) {
   string code=string.IsNullOrEmpty(errorCode)?"UPDATE_STAGE_FAILED":errorCode;
   updateInstalling=false;updateInstallStage="";updateInstallSub="";
   updateState=new UpdateCheckResult{
    State=UpdateState.Error,
    CurrentVersion=AppInfo.Version,
    LatestVersion=targetRelease?.LatestVersion??"",
    ReleaseUrl=targetRelease?.ReleaseUrl??"",
    Channel=targetRelease?.Channel??settings.UpdateChannel,
    IsPrerelease=targetRelease?.IsPrerelease==true,
    ErrorCode=code
   };
   RenderUpdateState();
   if(IsHandleCreated)FitServiceViewport();else LayoutInfo();
   string detail=updateStatusSub?.Text??code;
   LogEvent(L.T("Не удалось установить обновление"),detail+" ["+code+"]","WARN");
   if(nav!=null&&nav.Selected!=TabInfo&&Visible&&WindowState!=FormWindowState.Minimized&&updateToast!=null) {
    updateToast.ShowToast(L.T("Не удалось установить обновление")+": "+detail,Theme.Amber,6000);
   }
  }

  async Task InstallUpdateAsync() {
   if(updateInstalling||updateChecking||IsDisposed||Disposing)return;
   var targetRelease=updateState;
   bool isSwitchToStable=targetRelease!=null&&targetRelease.CanSwitchToStable&&settings.UpdateChannel==UpdateChecker.ChannelStable;
   if(targetRelease==null||(!targetRelease.CanSelfUpdate&&!isSwitchToStable))return;
   if(UpdateRestartBlocked){
    Tell(L.T("Обновление недоступно во время активной операции или при необходимости восстановления."));
    return;
   }
   string currentExe=Environment.ProcessPath;
#if TESTS
   if(!string.IsNullOrWhiteSpace(UpdateCurrentExePathForTest))currentExe=UpdateCurrentExePathForTest;
#endif
   bool saveCopyMode=false;
   string saveDestPath=null;
   if(!UpdateChecker.CanReplaceInPlace(currentExe,out string replaceReason)){
    if(replaceReason=="REPARSE_REJECTED"){
     Tell(L.T("Обнаружена небезопасная ссылка (reparse point) в пути программы. Автообновление заблокировано."));
     return;
    }
    if(replaceReason!="TARGET_NOT_WRITABLE"){
     Tell(L.T("Не найден исполняемый файл программы. Проверьте папку запуска или выберите другую папку для сохранения новой версии."));
     return;
    }
    string savePrompt=L.F("Папка программы защищена от записи. Скачать AGDNS {0}, проверить SHA-256 прямо здесь и сохранить новый AGDNS.exe в выбранную папку?",targetRelease.LatestVersion);
    bool confirmedSave;
#if TESTS
    confirmedSave=UpdateConfirmHookForTest!=null?UpdateConfirmHookForTest(savePrompt):CompactDialog.Confirm(this,L.T("Обновление"),savePrompt,L.T("Сохранить AGDNS.exe…"),L.En?"Cancel":"Отмена");
#else
    confirmedSave=CompactDialog.Confirm(this,L.T("Обновление"),savePrompt,L.T("Сохранить AGDNS.exe…"),L.En?"Cancel":"Отмена");
#endif
    if(!confirmedSave||IsDisposed||Disposing)return;
#if TESTS
    if(UpdateSaveDestinationHookForTest!=null){
     saveDestPath=UpdateSaveDestinationHookForTest();
    }else
#endif
    {
     using var sfd=new SaveFileDialog{
      Title=L.T("Сохранить новую версию AGDNS"),
      Filter=L.T("Программа")+" (*.exe)|*.exe",
      FileName="AGDNS.exe",
      OverwritePrompt=true,
      RestoreDirectory=true
     };
     if(sfd.ShowDialog(this)!=DialogResult.OK)return;
     saveDestPath=sfd.FileName;
    }
    if(string.IsNullOrWhiteSpace(saveDestPath))return;
    saveCopyMode=true;
   }else{
    string prompt=isSwitchToStable
     ?L.F("Перейти с бета-сборки {0} на стабильную версию {1}? Приложение скачает релиз по HTTPS, проверит SHA-256 и перезапустится. Ваши настройки и состояние DNS-моста сохранятся.",string.IsNullOrWhiteSpace(targetRelease.CurrentVersion)?AppInfo.Version:targetRelease.CurrentVersion,targetRelease.LatestVersion)
     :L.T("Установить версию ")+targetRelease.LatestVersion+L.T("? Приложение скачает релиз по HTTPS, проверит SHA-256 и перезапустится. Ваши настройки и состояние DNS-моста сохранятся.");
    string confirmBtn=isSwitchToStable?L.T("Перейти"):(L.En?"Install":"Установить");
    bool confirmedInstall;
#if TESTS
    confirmedInstall=UpdateConfirmHookForTest!=null?UpdateConfirmHookForTest(prompt):CompactDialog.Confirm(this,L.T("Обновление"),prompt,confirmBtn,L.En?"Cancel":"Отмена");
#else
    confirmedInstall=CompactDialog.Confirm(this,L.T("Обновление"),prompt,confirmBtn,L.En?"Cancel":"Отмена");
#endif
    if(!confirmedInstall)return;
   }
   if(IsDisposed||Disposing||updateInstalling||updateChecking||UpdateRestartBlocked){
    if(!IsDisposed&&!Disposing)Tell(L.T("Обновление недоступно во время активной операции или при необходимости восстановления."));
    return;
   }

   updateInstalling=true;
   dismissedUpdateVersion="";
   updateProgressBar.ResetProgress();
   updateInstallStage=L.T("Скачивание обновления…");
   updateInstallSub=targetRelease.LatestVersion;
   RenderUpdateState();
   if(IsHandleCreated)FitServiceViewport();else LayoutInfo();

   updateCts?.Cancel();updateCts?.Dispose();
   updateCts=CancellationTokenSource.CreateLinkedTokenSource(lifeCts.Token);
   var token=updateCts.Token;
   UpdateStageResult staged=null;
   bool helperStarted=false;
   try {
    string prevProgressStage="";
    var progress=new Progress<UpdateProgress>(p=>{
     if(IsDisposed||Disposing||!updateInstalling)return;
     string stage=p.Stage??"";
     if(stage=="verify"||stage=="checksum"){
      updateInstallStage=L.T("Проверка SHA-256…");
      updateInstallSub=targetRelease.AssetName;
      updateProgressBar.Progress=stage=="verify"?0.95f:0.08f;
      RenderUpdateState();
      LayoutInfo();
     }else if(stage=="download"){
      updateInstallStage=p.Percent>=0?L.F("Скачивание {0}%…",p.Percent):L.T("Скачивание обновления…");
      updateInstallSub=p.Percent>=0?targetRelease.LatestVersion+" · "+p.Percent+"%":targetRelease.LatestVersion;
      float prog=p.Percent>=0?Math.Clamp(p.Percent/100f,0.05f,0.92f):0.35f;
      updateProgressBar.Progress=prog;
      if(prevProgressStage=="download"&&updateProgressBar.Visible){
       if(updateStatusTitle!=null){updateStatusTitle.Text=updateInstallStage;updateStatusTitle.Invalidate();}
       if(updateStatusSub!=null){updateStatusSub.Text=updateInstallSub;updateStatusSub.Invalidate();}
       updateProgressBar.Invalidate();
       updateBanner?.SetInstalling(updateInstallStage,prog);
      }else{
       RenderUpdateState();
       LayoutInfo();
      }
     }else{
      RenderUpdateState();
      LayoutInfo();
     }
     prevProgressStage=stage;
    });
    System.Net.Http.HttpMessageHandler dlHandler=null;
    Func<string,CancellationToken,Task<string>> verProbe=null;
    string stageRoot=null;
#if TESTS
    dlHandler=UpdateDownloadHandlerForTest;
    verProbe=UpdateVersionProbeForTest;
    stageRoot=UpdateStagingRootForTest;
#endif
    staged=await UpdateChecker.DownloadAndStageAsync(targetRelease,progress,token,handlerOverride:dlHandler,updatesRoot:stageRoot,versionProbeOverride:verProbe,channel:UpdateChecker.ChannelStable,allowChannelSwitchDowngrade:isSwitchToStable);
    if(IsDisposed||Disposing||token.IsCancellationRequested){
     updateInstalling=false;updateInstallStage="";updateInstallSub="";
     if(!IsDisposed&&!Disposing){updateState=targetRelease;RenderUpdateState();if(IsHandleCreated)FitServiceViewport();else LayoutInfo();}
     return;
    }
    if(!staged.Ok){
     FailInstallUpdate(targetRelease,staged.ErrorCode);
     return;
    }
    if(saveCopyMode){
     updateInstallStage=L.T("Проверка SHA-256…");
     updateProgressBar.Progress=1f;
     RenderUpdateState();
     if(!UpdateChecker.TrySaveStagedExeToDestination(staged,saveDestPath,out string saveErr)){
      FailInstallUpdate(targetRelease,saveErr);
      return;
     }
     updateInstalling=false;updateInstallStage="";updateInstallSub="";
     updateState=targetRelease;
     RenderUpdateState();
     if(IsHandleCreated)FitServiceViewport();else LayoutInfo();
     Tell(L.F("Версия {0} скачана, проверена по SHA-256 и сохранена:\n{1}",targetRelease.LatestVersion,saveDestPath));
     return;
    }
    if(UpdateRestartBlocked){
     updateInstalling=false;updateInstallStage="";updateInstallSub="";
     updateState=targetRelease;
     RenderUpdateState();
     if(IsHandleCreated)FitServiceViewport();else LayoutInfo();
     Tell(L.T("Обновление недоступно во время активной операции или при необходимости восстановления."));
     return;
    }
    updateInstallStage=L.T("Подготовка перезапуска…");
    updateInstallSub=targetRelease.LatestVersion;
    updateProgressBar.Progress=1f;
    RenderUpdateState();
    SaveSettings();
#if TESTS
    if(UpdateLaunchApplySuppressedForTest){
     UpdateLaunchApplyCallsForTest++;
     updateInstalling=false;updateInstallStage="";updateInstallSub="";
     updateState=targetRelease;
     RenderUpdateState();
     if(IsHandleCreated)FitServiceViewport();else LayoutInfo();
     return;
    }
#endif
    if(!UpdateChecker.TryLaunchApplyUpdate(staged,currentExe,minimized:false,out string launchErr)){
     FailInstallUpdate(targetRelease,launchErr);
     return;
    }
    helperStarted=true;
    updateLaunching=true;
    exiting=true;
    CrashGuard.MarkClean();
    Application.Exit();
   }catch(OperationCanceledException){
    updateInstalling=false;updateInstallStage="";updateInstallSub="";
    if(!IsDisposed&&!Disposing){updateState=targetRelease;RenderUpdateState();if(IsHandleCreated)FitServiceViewport();else LayoutInfo();}
   }catch{
    if(!IsDisposed&&!Disposing){
     FailInstallUpdate(targetRelease,"UPDATE_STAGE_FAILED");
    }else{
     updateInstalling=false;updateInstallStage="";updateInstallSub="";
    }
   }finally{
    if(!helperStarted&&staged?.Ok==true)UpdateChecker.SchedulePostUpdateCleanup(staged.StageDir);
   }
  }

  static bool IsInstallUpdateError(string code)=>code switch{
   "CHECKSUM_MISMATCH" or "CHECKSUM_MISSING" or "CHECKSUM_DOWNLOAD_FAILED" or "CHECKSUM_TOO_LARGE" or
   "ARCHIVE_INVALID" or "ARCHIVE_MISSING_EXE" or "INVALID_EXECUTABLE" or "UNSUPPORTED_ARCH" or
   "VERSION_PROBE_MISMATCH" or "VERSION_PROBE_FAILED" or "DOWNLOAD_TRUNCATED" or
   "UNSAFE_REDIRECT" or "TOO_MANY_REDIRECTS" or "UPDATE_STAGE_FAILED" or "HELPER_START_FAILED" or
   "ASSET_UNAVAILABLE" or "PACKAGE_TOO_LARGE" or "TARGET_NOT_WRITABLE" or "REPARSE_REJECTED" or "INSUFFICIENT_DISK_SPACE" or
   "STAGED_MISSING" or "INVALID_TARGET" or "TARGET_MISSING" or "BETA_ON_STABLE_CHANNEL" or "CHANNEL_UNKNOWN" or
   "UPDATE_NOT_READY" or "REPLACE_FAILED" or "POST_VERIFY_MISMATCH" or "TARGET_CHANGED" or "ROLLBACK_FAILED" or "RECEIPT_FAILED" or "STAGE_COPY_VERIFY_FAILED" or "STAGED_HASH_MISMATCH" or "NO_UPDATE_AVAILABLE"=>true,
   _=>false
  };

  void ShowUpdateNotice() {
   string err=UpdateChecker.ConsumeLastUpdateError();
   if(string.IsNullOrWhiteSpace(err))return;
   LogEvent(L.T("Предыдущее обновление не удалось и было отменено"),"Update failed and rolled back: "+err,"WARN");
   Tell(L.T("Предыдущее обновление не удалось и было отменено: ")+err);
  }

  void RenderUpdateState() {
   if(updateStatusTitle==null)return;
   if(updateState?.State==UpdateState.UpdateAvailable&&(updateState.IsBeta||UpdateChecker.IsPrereleaseVersion(updateState.LatestVersion))){
    updateState=new UpdateCheckResult{State=UpdateState.NotChecked,CurrentVersion=AppInfo.Version};
    lastConfirmedUpdate=null;
    nav.UpdateAvailable=false;
   }
   var st=updateState??new UpdateCheckResult{State=UpdateState.NotChecked,CurrentVersion=AppInfo.Version};
   updateStatusIcon.State=updateInstalling?UpdateState.Checking:st.State;
   updateCheckBtn.Enabled=!updateChecking&&!updateInstalling;
   updateProgressBar.Visible=updateInstalling;
   bool isInstallErr=st.State==UpdateState.Error&&IsInstallUpdateError(st.ErrorCode);
   bool canSwitchStable=!updateInstalling&&st.CanSwitchToStable&&settings.UpdateChannel==UpdateChecker.ChannelStable;
   // Never offer an older or same release as an update (except explicit beta->stable switchback),
   // and never clutter the card with a competing GitHub link when direct self-update is available.
   bool showRelease=!updateInstalling&&((st.State==UpdateState.UpdateAvailable&&!st.CanSelfUpdate)||(isInstallErr&&!string.IsNullOrWhiteSpace(st.ReleaseUrl)));
   bool showInstall=!updateInstalling&&((st.State==UpdateState.UpdateAvailable&&st.CanSelfUpdate)||canSwitchStable);
   bool showDetails=!updateInstalling&&(st.State==UpdateState.UpdateAvailable||canSwitchStable);
   updateDetailsLink.Visible=showDetails;
   updateInstallLink.Text=canSwitchStable?L.T("Перейти на стабильную"):L.T("Скачать и установить");
   Color installInk=canSwitchStable?Theme.AccentHover:Theme.Green;
   updateInstallLink.LinkColor=installInk;
   updateInstallLink.ActiveLinkColor=canSwitchStable?Theme.Accent:Theme.Green;
   updateInstallLink.VisitedLinkColor=installInk;
   updateInstallLink.Visible=showInstall;
   updateOpenLink.Visible=showRelease;
   if(updateCancelLink!=null)updateCancelLink.Visible=updateInstalling;
   if(updateBanner!=null){
    if(updateInstalling){
     updateBanner.SetInstalling(string.IsNullOrEmpty(updateInstallStage)?L.T("Скачивание обновления…"):updateInstallStage,updateProgressBar.Progress);
    }else if(st.State==UpdateState.UpdateAvailable&&st.CanSelfUpdate){
     updateBanner.SetAvailable(st.LatestVersion,false,!updateChecking&&!updateInstalling);
    }
    if(!IsHandleCreated)updateBanner.Visible=ShouldShowUpdateBanner;
   }
   if(nav!=null){
    nav.UpdateTooltipText=(!updateInstalling&&st.State==UpdateState.UpdateAvailable&&!string.IsNullOrWhiteSpace(st.LatestVersion))
     ?L.F("Доступно обновление AGDNS {0} — нажмите, чтобы открыть",st.LatestVersion):"";
   }
   pages[TabInfo]?.Invalidate();
   if(updateInstalling){
    updateStatusTitle.ForeColor=Theme.StatusInfo;
    updateStatusTitle.Text=string.IsNullOrEmpty(updateInstallStage)?L.T("Скачивание обновления…"):updateInstallStage;
    updateStatusSub.Text=updateInstallSub;
    return;
   }
   string cur=string.IsNullOrEmpty(st.CurrentVersion)?AppInfo.Version:st.CurrentVersion;
   switch(st.State){
    case UpdateState.Checking:
     updateStatusTitle.ForeColor=Theme.StatusInfo;
     updateStatusTitle.Text=L.T("Проверка обновлений…");
     updateStatusSub.Text="GitHub Releases";
     break;
    case UpdateState.UpToDate:
     updateStatusTitle.ForeColor=Theme.Green;
     updateStatusTitle.Text=L.T("Актуальная версия");
     updateStatusSub.Text=(L.T("Версия")+" "+cur);
     break;
    case UpdateState.UpdateAvailable:
     updateStatusTitle.ForeColor=Theme.StatusInfo;
     updateStatusTitle.Text=L.F("Доступна версия {0}",st.LatestVersion);
     updateStatusSub.Text=L.F("Текущая: {0}",cur);
     break;
    case UpdateState.AheadOfRelease:
     updateStatusTitle.ForeColor=Theme.Green;
     if(canSwitchStable){
      updateStatusTitle.Text=L.T("Установлена бета-сборка");
      updateStatusSub.Text=cur+" · "+L.T("Релиз")+": "+st.LatestVersion;
     }else{
      updateStatusTitle.Text=L.T("Сборка новее релиза");
      updateStatusSub.Text=L.T("Версия")+" "+cur+"  ·  GitHub: "+st.LatestVersion;
     }
     break;
    case UpdateState.Error:
     updateStatusTitle.ForeColor=Theme.Amber;
     // O5-06 presenter: apply-phase failures name the visible stage and the next action, not a generic GitHub error.
     if(st.ErrorCode=="UPDATE_NOT_READY"||st.ErrorCode=="REPLACE_FAILED"||st.ErrorCode=="POST_VERIFY_MISMATCH"){
      updateStatusTitle.Text=L.T("Новая версия не прошла проверку запуска");
      updateStatusSub.Text=L.T("Предыдущая версия была восстановлена автоматически");
      break;
     }
     if(st.ErrorCode=="ROLLBACK_FAILED"){
      updateStatusTitle.Text=L.T("Требуется восстановление");
      updateStatusSub.Text=L.T("Автоматический откат не удался; сохраните файл квитанции обновления для восстановления");
      break;
     }
     if(st.ErrorCode=="TARGET_CHANGED"){
      updateStatusTitle.Text=L.T("Не удалось установить обновление");
      updateStatusSub.Text=L.T("Файл программы изменился во время обновления; он не был перезаписан");
      break;
     }
     updateStatusTitle.Text=isInstallErr?L.T("Не удалось установить обновление"):L.T("Не удалось проверить обновления");
     updateStatusSub.Text=st.ErrorCode switch{
      "NO_RELEASE"=>L.T("Стабильные релизы не найдены"),
      "NO_STABLE_RELEASE"=>L.T("Стабильный релиз не опубликован"),
      "BETA_ON_STABLE_CHANNEL"=>L.T("Бета-сборка недоступна при подписке на стабильные релизы"),
      "CHANNEL_UNKNOWN"=>L.T("Неизвестный тип подписки"),
      "NO_UPDATE_AVAILABLE"=>L.T("Обновление больше не требуется"),
      "RATE_LIMIT"=>L.T("Превышен лимит запросов GitHub"),
      "TIMEOUT"=>L.T("Превышено время ожидания"),
      "NETWORK"=>L.T("Нет ответа от GitHub"),
      "CHECKSUM_MISMATCH" or "STAGED_HASH_MISMATCH"=>L.T("Контрольная сумма SHA-256 не совпала"),
      "STAGE_COPY_VERIFY_FAILED"=>L.T("Ошибка проверки сохранённого файла (SHA-256)"),
      "RECEIPT_FAILED"=>L.T("Не удалось сохранить квитанцию обновления"),
      "CHECKSUM_MISSING"=>L.T("Не найдена контрольная сумма SHA-256"),
      "CHECKSUM_TOO_LARGE"=>L.T("Файл контрольной суммы слишком велик"),
      "TARGET_NOT_WRITABLE"=>L.T("Папка программы недоступна для записи"),
      "TARGET_MISSING" or "INVALID_TARGET"=>L.T("Не найден файл программы для обновления"),
      "REPARSE_REJECTED"=>L.T("Обнаружена небезопасная ссылка (reparse point)"),
      "INSUFFICIENT_DISK_SPACE"=>L.T("Недостаточно места на диске"),
      "ARCHIVE_INVALID" or "ARCHIVE_MISSING_EXE" or "INVALID_EXECUTABLE" or "UNSUPPORTED_ARCH" or "VERSION_PROBE_MISMATCH" or "VERSION_PROBE_FAILED"=>L.T("Повреждённый архив или исполняемый файл"),
      "DOWNLOAD_TRUNCATED"=>L.T("Загрузка прервана"),
      "UNSAFE_REDIRECT" or "TOO_MANY_REDIRECTS"=>L.T("Небезопасное перенаправление при загрузке"),
      "UPDATE_STAGE_FAILED" or "HELPER_START_FAILED" or "ASSET_UNAVAILABLE" or "PACKAGE_TOO_LARGE" or "CHECKSUM_DOWNLOAD_FAILED" or "STAGED_MISSING"=>L.T("Не удалось подготовить обновление"),
      _=>L.T("Ошибка ответа GitHub")
     };
     break;
    default:
     updateStatusTitle.ForeColor=Theme.Text;
     updateStatusTitle.Text=L.T("Обновления");
     updateStatusSub.Text=L.T("Проверить на GitHub");
     break;
   }
  }

  int LayoutInfo()=>LayoutInfo(null);
  int LayoutInfo(int? forcedAvailW) {
   if(infoTitle==null)return 0;
   var page=pages[TabInfo];
   float s=LayoutScale;int R(float v)=>(int)Math.Round(v*s);
   int pad=R(16);
   int availW=forcedAvailW??(page.ClientSize.Width>0?page.ClientSize.Width:R(W));
   int pageH=page.ClientSize.Height>0?page.ClientSize.Height:R(PageBottom-HeaderH);
   // Windows can cap a high-DPI window to a short work area. Tighten spacing,
   // keeping the same text size and the complete changelog and credit.
   bool compact=pageH<R(440);
   int iw=Math.Max(1,availW-2*pad);
   bool isInstallErr=updateState.State==UpdateState.Error&&IsInstallUpdateError(updateState.ErrorCode);
   bool canSwitchStable=!updateInstalling&&updateState.CanSwitchToStable&&settings.UpdateChannel==UpdateChecker.ChannelStable;
   bool showRelease=!updateInstalling&&((updateState.State==UpdateState.UpdateAvailable&&!updateState.CanSelfUpdate)||(isInstallErr&&!string.IsNullOrWhiteSpace(updateState.ReleaseUrl)));
   bool showInstall=!updateInstalling&&((updateState.State==UpdateState.UpdateAvailable&&updateState.CanSelfUpdate)||canSwitchStable);
   bool showDetails=!updateInstalling&&(updateState.State==UpdateState.UpdateAvailable||canSwitchStable);
   bool showCancel=updateInstalling&&updateCancelLink!=null;
   int scroll=page.AutoScrollPosition.Y;
   string key=availW+"|"+pageH+"|"+scroll+"|"+s+"|"+versionLabel.Text+"|"+infoText.Text+"|"+updateStatusTitle.Text+"|"+updateStatusSub.Text+"|"+updateInstalling+"|"+showDetails+"|"+showRelease+"|"+showInstall+"|"+updateInstallLink.Text+"|"+showCancel+"|"+changelogSectionLabel.Text+"|"+changelogDateLabel.Text+"|"+changelogSummaryLabel.Text+"|"+changelogOpenRow.Text+"|"+githubLinkRow.Subtitle+"|"+newsLinkRow.Text+"|"+infoAuthorLabel.Text;
   if(key==infoLayoutKey)return infoLayoutNeed;

   int Fit(Label l,int width)=>FitWrappedLabelHeight(l,width,0,s);

   // 1. Open App Identity Hero
   int logoSz=R(46),tx=pad+logoSz+R(14),tw=Math.Max(1,pad+iw-tx);
   var titlePref=infoTitle.GetPreferredSize(Size.Empty);
   int titleGdiW;
   if(infoTitle.IsHandleCreated){
    using var mg=infoTitle.CreateGraphics();
    titleGdiW=TextRenderer.MeasureText(mg,infoTitle.Text??"",infoTitle.Font,Size.Empty,TextFormatFlags.SingleLine).Width;
   }else{
    titleGdiW=TextRenderer.MeasureText(infoTitle.Text??"",infoTitle.Font,Size.Empty,TextFormatFlags.SingleLine).Width;
   }
   int titleW=Math.Min(tw,Math.Max(R(68),Math.Max(titlePref.Width,titleGdiW)+R(4)));
   int hTitle=Math.Max(R(22),Math.Max(titlePref.Height,infoTitle.Font.Height+R(2)));
   int hSub=Fit(infoSubtitle,tw);
   int hVer=Fit(versionLabel,tw);
   int idTextH=hTitle+R(1)+hSub+R(1)+hVer;
   int heroHeadH=Math.Max(logoSz,idTextH);
   int hDesc=Fit(infoText,iw);

   // 2. Updates Functional Card
   int updPadX=R(13),updPadY=updateInstalling||compact?R(6):R(9);
   int btnSz=R(30),iconSz=R(20);
   int updInnerLeft=pad+updPadX;
   int textLeft=updInnerLeft+iconSz+R(11);
   int textW=Math.Max(1,pad+iw-updPadX-btnSz-R(10)-textLeft);
   int actionsW=Math.Max(textW,pad+iw-updPadX-textLeft);
   int hUpdTitle=Math.Max(R(16),TextRenderer.MeasureText("Ag",updateStatusTitle.Font,Size.Empty,TextFormatFlags.SingleLine|TextFormatFlags.NoPadding).Height);
   int hUpdSub=Math.Max(R(14),Fit(updateStatusSub,textW));
   int linkGap=R(12);
   int wInstall=showInstall?Math.Min(actionsW,updateInstallLink.GetPreferredSize(Size.Empty).Width+R(2)):0;
   int wDetails=showDetails?Math.Min(actionsW,updateDetailsLink.GetPreferredSize(Size.Empty).Width+R(2)):0;
   int wOpen=showRelease?Math.Min(actionsW,updateOpenLink.GetPreferredSize(Size.Empty).Width+R(2)):0;
   int wCancel=showCancel?Math.Min(actionsW,updateCancelLink.GetPreferredSize(Size.Empty).Width+R(2)):0;
   // Action links have already been given their preferred width. Measuring across
   // unrelated DPIs here can reserve two lines for a one-line link.
   int ActionHeight(LinkLabel link,int width)=>link.GetPreferredSize(new Size(Math.Max(1,width),0)).Height;
   int hInstall=showInstall?ActionHeight(updateInstallLink,wInstall):0;
   int hDetails=showDetails?ActionHeight(updateDetailsLink,wDetails):0;
   int hOpen=showRelease?ActionHeight(updateOpenLink,wOpen):0;
   int hCancel=showCancel?ActionHeight(updateCancelLink,wCancel):0;
   var visLinks=new List<(LinkLabel Link,int W,int H)>(3);
   if(showInstall)visLinks.Add((updateInstallLink,wInstall,hInstall));
   if(showDetails)visLinks.Add((updateDetailsLink,wDetails,hDetails));
   if(showRelease)visLinks.Add((updateOpenLink,wOpen,hOpen));
   if(showCancel)visLinks.Add((updateCancelLink,wCancel,hCancel));
   int hUpdLinks=0;
   if(visLinks.Count>0){
    int lx=0,rowH=0;
    for(int i=0;i<visLinks.Count;i++){
     int w=visLinks[i].W,h=visLinks[i].H;
     if(lx>0&&lx+w>actionsW){hUpdLinks+=rowH+R(3);lx=0;rowH=0;}
     lx+=w+linkGap;rowH=Math.Max(rowH,h);
    }
    hUpdLinks+=rowH+(updateInstalling?R(2):R(6));
   }
   int progH=updateInstalling?R(4)+R(5):0;
   int headBlockH=hUpdTitle+R(1)+hUpdSub;
   int updInnerH=Math.Max(btnSz,headBlockH+progH+hUpdLinks);
   int updCardH=updPadY+updInnerH+updPadY;

   // 3. Current Version Summary + Full Changelog entry
   int dateW=Math.Min(iw/2,Math.Max(R(64),changelogDateLabel.GetPreferredSize(Size.Empty).Width+R(4)));
   int secW=Math.Max(1,iw-dateW-R(8));
   int hSec=Math.Max(R(15),Math.Max(Fit(changelogSectionLabel,secW),Fit(changelogDateLabel,dateW)));
   int hSummary=Fit(changelogSummaryLabel,iw);
   int chOpenH=R(32);

   // 4. External Links (GitHub & Telegram)
   int linkRowH=compact?R(38):R(44),linkRowGap=R(5);

   // 5. Footer
   int hAuthor=Fit(infoAuthorLabel,iw);

   // Consistent vertical rhythm (13-16 px major section spacing)
   int topPad=R(6),botPad=R(5),sectionGap=compact?R(7):R(13);

   page.SuspendLayout();
   try{
    int docY=topPad;

    // Place 1: Identity Hero
    infoLogo.SetBounds(pad,docY+scroll+(heroHeadH-logoSz)/2,logoSz,logoSz);
    int ty=docY+scroll+(heroHeadH-idTextH)/2;
    infoTitle.SetBounds(tx,ty,titleW,hTitle);
    infoSubtitle.SetBounds(tx,ty+hTitle+R(1),tw,hSub);
    versionLabel.SetBounds(tx,ty+hTitle+R(1)+hSub+R(1),tw,hVer);
    docY+=heroHeadH+R(7);
    infoText.SetBounds(pad,docY+scroll,iw,hDesc);
    docY+=hDesc;

    // Place 2: Updates Card
    docY+=sectionGap;
    int card2DocTop=docY;
    int innerTop=docY+updPadY+scroll;
    updateStatusIcon.SetBounds(updInnerLeft,innerTop+Math.Max(0,(headBlockH-iconSz)/2),iconSz,iconSz);
    updateStatusTitle.SetBounds(textLeft,innerTop,textW,hUpdTitle);
    updateStatusSub.SetBounds(textLeft,innerTop+hUpdTitle+R(1),textW,hUpdSub);
    int curY=innerTop+headBlockH;
    if(updateInstalling){
     updateProgressBar.SetBounds(textLeft,curY+R(5),actionsW,R(5));
     curY+=R(12);
    }else{
     updateProgressBar.SetBounds(textLeft,innerTop,1,1);
    }
    updateDetailsLink.SetBounds(textLeft,innerTop,1,1);
    updateInstallLink.SetBounds(textLeft,innerTop,1,1);
    updateOpenLink.SetBounds(textLeft,innerTop,1,1);
    if(updateCancelLink!=null)updateCancelLink.SetBounds(textLeft,innerTop,1,1);
    if(visLinks.Count>0){
     int uniformLinkH=0;
     for(int i=0;i<visLinks.Count;i++)uniformLinkH=Math.Max(uniformLinkH,visLinks[i].H);
     int lx=textLeft,ly=curY+(updateInstalling?R(2):R(5));
     for(int i=0;i<visLinks.Count;i++){
      var item=visLinks[i];
      if(lx>textLeft&&lx+item.W>textLeft+actionsW){ly+=uniformLinkH+R(3);lx=textLeft;}
      item.Link.SetBounds(lx,ly,item.W,uniformLinkH);
      lx+=item.W+linkGap;
     }
    }
    updateCheckBtn.SetBounds(pad+iw-updPadX-btnSz,innerTop+Math.Max(0,(headBlockH-btnSz)/2),btnSz,btnSz);
    infoCardUpdateRect=new Rectangle(pad,card2DocTop,iw,updCardH);
    docY=card2DocTop+updCardH;

    // Place 3: Current Version & Changelog Summary
    // When update links enlarge the card, tighten the following gaps so the page still fits without scrolling.
    docY+=visLinks.Count>0?R(5):sectionGap;
    changelogSectionLabel.SetBounds(pad,docY+scroll,secW,hSec);
    changelogDateLabel.SetBounds(pad+iw-dateW,docY+scroll,dateW,hSec);
    docY+=hSec+R(5);
    changelogSummaryLabel.SetBounds(pad,docY+scroll,iw,hSummary);
    docY+=hSummary+R(6);
    changelogOpenRow.SetBounds(pad,docY+scroll,iw,chOpenH);
    docY+=chOpenH;

    // Subtle divider before External Links
    int linksGap=visLinks.Count>0?R(8):sectionGap;
    infoLinksDividerY=docY+linksGap/2;
    docY+=linksGap;

    // Place 4: External Links (GitHub & Telegram)
    githubLinkRow.SetBounds(pad,docY+scroll,iw,linkRowH);
    docY+=linkRowH+linkRowGap;
    newsLinkRow.SetBounds(pad,docY+scroll,iw,linkRowH);
    docY+=linkRowH;

    // Place 5: Developer Signature Footer
    int minAuthorDocY=docY+R(7);
    int bottomAuthorDocY=pageH-hAuthor-botPad;
    int authorDocY=Math.Max(minAuthorDocY,bottomAuthorDocY);
    infoAuthorLabel.SetBounds(pad,authorDocY+scroll,iw,hAuthor);

    infoLayoutKey=key;
    infoLayoutNeed=authorDocY+hAuthor+botPad;
   }finally{
    page.ResumeLayout(false);
   }
   bool wantScroll=infoLayoutNeed>pageH;
   // Reserve vertical scrollbar width before WinForms computes HorizontalScroll, so a transient wide row never creates a horizontal scrollbar.
   if(wantScroll&&!page.VerticalScroll.Visible&&!infoLayoutReentering){
    int sbW=SystemInformation.GetVerticalScrollBarWidthForDpi(DeviceDpi);
    int targetW=Math.Max(1,availW-sbW);
    infoLayoutReentering=true;
    try{
     infoLayoutKey=null;
     LayoutInfo(targetW);
     page.AutoScrollMinSize=new Size(0,infoLayoutNeed);
     page.PerformLayout();
     if(page.ClientSize.Width!=targetW){infoLayoutKey=null;LayoutInfo(null);}
    }finally{infoLayoutReentering=false;}
    page.Invalidate();
    return infoLayoutNeed;
   }
   Size wantMin=wantScroll?new Size(0,infoLayoutNeed):Size.Empty;
   bool scrollReset=!wantScroll&&page.AutoScrollPosition!=Point.Empty;
   if(scrollReset)page.AutoScrollPosition=Point.Empty;
   if(page.AutoScrollMinSize!=wantMin||scrollReset||page.HorizontalScroll.Visible){
    page.AutoScrollMinSize=wantMin;
    page.PerformLayout();
   }
   if(!infoLayoutReentering&&(page.ClientSize.Width!=availW||scrollReset)){
    infoLayoutReentering=true;
    try{infoLayoutKey=null;return LayoutInfo(null);}
    finally{infoLayoutReentering=false;}
   }
   page.Invalidate();
   return infoLayoutNeed;
  }

  static void OpenUrl(string url){
   if(string.IsNullOrWhiteSpace(url)||!Uri.TryCreate(url.Trim(),UriKind.Absolute,out var uri)||uri.Scheme!=Uri.UriSchemeHttps)return;
#if TESTS
   if(OpenUrlHookForTest!=null){OpenUrlHookForTest(uri.AbsoluteUri);return;}
#endif
   try{Process.Start(new ProcessStartInfo(uri.AbsoluteUri){UseShellExecute=true});}catch{}
  }

  sealed class ChangelogEntryRow:Surface {
   string badge="";
   readonly Anim hoverA,downA;
   [Browsable(false),DesignerSerializationVisibility(DesignerSerializationVisibility.Hidden)]
   public string Badge{get=>badge;set{if(badge!=value){badge=value??"";Invalidate();}}}
   public ChangelogEntryRow(){
    Cursor=Cursors.Hand;AccessibleRole=AccessibleRole.PushButton;
    hoverA=new Anim(this,0f,Theme.HoverMs);
    downA=new Anim(this,0f,Theme.PressMs);
   }
   protected override void OnMouseEnter(EventArgs e){hoverA.To(1f);base.OnMouseEnter(e);}
   protected override void OnMouseLeave(EventArgs e){hoverA.To(0f);downA.To(0f);base.OnMouseLeave(e);}
   protected override void OnMouseDown(MouseEventArgs e){if(e.Button==MouseButtons.Left)downA.To(1f);base.OnMouseDown(e);}
   protected override void OnMouseUp(MouseEventArgs e){downA.To(0f);base.OnMouseUp(e);}
   protected override void OnTextChanged(EventArgs e){AccessibleName=Text;Invalidate();base.OnTextChanged(e);}
   protected override bool IsInputKey(Keys k)=>k==Keys.Space||k==Keys.Enter||base.IsInputKey(k);
   protected override void OnKeyUp(KeyEventArgs e){if(e.KeyCode==Keys.Space||e.KeyCode==Keys.Enter){OnClick(EventArgs.Empty);e.Handled=true;}base.OnKeyUp(e);}
   protected override void OnPaint(PaintEventArgs e) {
    var g=e.Graphics;g.SmoothingMode=SmoothingMode.AntiAlias;float k=K;
    var rf=new RectangleF(.5f,.5f,Math.Max(1,Width-2),Math.Max(1,Height-2));
    float rad=Theme.RadiusMd*k;
    Color baseFill=Theme.Mix(Theme.Bg,Theme.Card,0.45f);
    Color fill=Theme.Mix(Theme.Mix(baseFill,Theme.RowHover,hoverA.Value),Theme.NeutralPressed,downA.Value);
    Color edge=Theme.Mix(Theme.Divider,Theme.Line,hoverA.Value);
    using(var p=Theme.Round(rf,rad)){
     using(var b=new SolidBrush(fill))g.FillPath(b,p);
     using(var pen=new Pen(edge,1f))g.DrawPath(pen,p);
    }

    const TextFormatFlags flags=TextFormatFlags.VerticalCenter|TextFormatFlags.SingleLine|TextFormatFlags.NoPadding;
    int padX=(int)Math.Round(12*k);
    float chevR=3.5f*k,chevX=Width-padX-3*k,cy=Height/2f;
    Color chevInk=Theme.Mix(Theme.Muted,Theme.Text,hoverA.Value);
    Icons.DrawChevron(g,chevX,cy,chevR,chevInk,ChevronDirection.Right,1.5f*k);

    int rightLimit=(int)Math.Floor(chevX-chevR-10*k);
    if(!string.IsNullOrEmpty(badge)){
     var badgeFont=Theme.CachedPaintFont(7.5f,k);
     int bw=TextRenderer.MeasureText(g,badge,badgeFont,Size.Empty,flags).Width;
     if(rightLimit-bw>padX+(int)Math.Round(120*k)){
      TextRenderer.DrawText(g,badge,badgeFont,new Rectangle(rightLimit-bw,0,bw+2,Height),Theme.MutedDim,flags);
      rightLimit-=bw+(int)Math.Round(10*k);
     }
    }

    var titleFont=Theme.CachedPaintFont(8.5f,k,true);
    Color titleInk=Theme.Mix(Theme.StatusInfo,Theme.Text,hoverA.Value*0.45f);
    TextRenderer.DrawText(g,Text,titleFont,new Rectangle(padX,0,Math.Max(1,rightLimit-padX),Height),titleInk,flags|TextFormatFlags.EndEllipsis);
    if(ShowFocusCues)Theme.FocusRing(g,this,Theme.RadiusMd);
   }
  }

  sealed class UpdateProgressBar:Surface {
   readonly Anim valA;
   public UpdateProgressBar(){valA=new Anim(this,0f,160);}
   [Browsable(false),DesignerSerializationVisibility(DesignerSerializationVisibility.Hidden)]public float Progress{get=>valA.Target;set=>valA.To(Math.Clamp(value,0f,1f),!Motion.Enabled);}
   public void ResetProgress()=>valA.To(0f,true);
   protected override void OnPaint(PaintEventArgs e) {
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

  sealed class UpdateStatusIcon:Surface {
   UpdateState state=UpdateState.NotChecked;
   bool spinning;
   long spinStart;
   float spinDeg;
   [Browsable(false),DesignerSerializationVisibility(DesignerSerializationVisibility.Hidden)]public UpdateState State{
    get=>state;
    set{
     if(state!=value){
      state=value;
      if(state==UpdateState.Checking)StartSpin();
      Invalidate();
     }
    }
   }
   protected override void OnVisibleChanged(EventArgs e){base.OnVisibleChanged(e);if(Visible&&state==UpdateState.Checking)StartSpin();}
   void StartSpin(){
    if(spinning||!Motion.Enabled||!Visible||FindForm()?.WindowState==FormWindowState.Minimized)return;
    spinning=true;spinStart=Stopwatch.GetTimestamp();
    Motion.Run(()=>{
     if(IsDisposed||state!=UpdateState.Checking||!Motion.Enabled||!Visible||FindForm()?.WindowState==FormWindowState.Minimized){spinning=false;spinDeg=0f;return false;}
     spinDeg=(float)(((Stopwatch.GetTimestamp()-spinStart)*360.0/Stopwatch.Frequency)%360.0);
     Invalidate();
     return true;
    });
   }
   protected override void OnPaint(PaintEventArgs e) {
    var g=e.Graphics;g.SmoothingMode=SmoothingMode.AntiAlias;
    float k=K,sz=Math.Min(Width,Height),pad=1.5f*k;
    var r=new RectangleF((Width-sz)/2f+pad,(Height-sz)/2f+pad,sz-2*pad,sz-2*pad);
    Color ink=state switch{
     UpdateState.UpToDate=>Theme.Green,
     UpdateState.AheadOfRelease=>Theme.Green,
     UpdateState.UpdateAvailable=>Theme.AccentHover,
     UpdateState.Checking=>Theme.AccentHover,
     UpdateState.Error=>Theme.Amber,
     _=>Theme.Muted
    };
    Color bgTint=state switch{
     UpdateState.UpToDate=>Theme.StatusGoodBg,
     UpdateState.AheadOfRelease=>Theme.StatusGoodBg,
     UpdateState.UpdateAvailable=>Theme.StatusInfoBg,
     UpdateState.Checking=>Theme.StatusInfoBg,
     UpdateState.Error=>Theme.StatusWarnBg,
     _=>Theme.Raised
    };
    using(var bg=new SolidBrush(bgTint))g.FillEllipse(bg,r);
    using var pen=new Pen(ink,1.5f*k){StartCap=LineCap.Round,EndCap=LineCap.Round,LineJoin=LineJoin.Round};
    g.DrawEllipse(pen,r);
    float cx=r.X+r.Width/2f,cy=r.Y+r.Height/2f,u=r.Width/16f;
    switch(state){
     case UpdateState.UpToDate:
     case UpdateState.AheadOfRelease:
      g.DrawLines(pen,new[]{new PointF(cx-3.2f*u,cy+.2f*u),new PointF(cx-.8f*u,cy+2.8f*u),new PointF(cx+3.6f*u,cy-2.4f*u)});
      break;
     case UpdateState.UpdateAvailable:
      g.DrawLine(pen,cx,cy-3.5f*u,cx,cy+3.2f*u);
      g.DrawLines(pen,new[]{new PointF(cx-2.8f*u,cy+.6f*u),new PointF(cx,cy+3.5f*u),new PointF(cx+2.8f*u,cy+.6f*u)});
      break;
     case UpdateState.Error:
      g.DrawLine(pen,cx,cy-3.4f*u,cx,cy+1.1f*u);
      using(var b=new SolidBrush(ink))g.FillEllipse(b,cx-.95f*u,cy+2.6f*u,1.9f*u,1.9f*u);
      break;
     case UpdateState.Checking:
      g.DrawArc(pen,new RectangleF(cx-3.8f*u,cy-3.8f*u,7.6f*u,7.6f*u),-45f+(Motion.Enabled?spinDeg:0f),250f);
      break;
     default:
      using(var b=new SolidBrush(ink))g.FillEllipse(b,cx-.95f*u,cy-3.6f*u,1.9f*u,1.9f*u);
      g.DrawLine(pen,cx,cy-.8f*u,cx,cy+3.5f*u);
      break;
    }
   }
  }

  internal sealed class InfoLinkRow:Surface {
   public enum Mark{GitHub,Telegram}
   public Mark MarkKind=Mark.GitHub;
   string sub="";
   readonly Anim hoverA,downA;
   [Browsable(false),DesignerSerializationVisibility(DesignerSerializationVisibility.Hidden)]public string Subtitle{get=>sub;set{if(sub!=value){sub=value;Invalidate();}}}
   public InfoLinkRow(){AccessibleRole=AccessibleRole.Link;Cursor=Cursors.Hand;Font=Theme.F(Theme.LinkTitlePt,true);Height=46;hoverA=new Anim(this,0f,Theme.HoverMs);downA=new Anim(this,0f,Theme.PressMs);}
   protected override void OnMouseEnter(EventArgs e){hoverA.To(1f);base.OnMouseEnter(e);}
   protected override void OnMouseLeave(EventArgs e){hoverA.To(0f);downA.To(0f);base.OnMouseLeave(e);}
   protected override void OnMouseDown(MouseEventArgs e){if(e.Button==MouseButtons.Left)downA.To(1f);base.OnMouseDown(e);}
   protected override void OnMouseUp(MouseEventArgs e){downA.To(0f);base.OnMouseUp(e);}
   protected override void OnTextChanged(EventArgs e){AccessibleName=Text;Invalidate();base.OnTextChanged(e);}
   protected override bool IsInputKey(Keys k)=>k==Keys.Space||k==Keys.Enter||base.IsInputKey(k);
   protected override void OnKeyUp(KeyEventArgs e){if(e.KeyCode==Keys.Space||e.KeyCode==Keys.Enter){OnClick(EventArgs.Empty);e.Handled=true;}base.OnKeyUp(e);}
   protected override void OnPaint(PaintEventArgs e) {
    var g=e.Graphics;g.SmoothingMode=SmoothingMode.AntiAlias;float k=K;
    var rf=new RectangleF(.5f,.5f,Math.Max(1,Width-2),Math.Max(1,Height-2));
    Color restFill=Theme.Mix(Theme.Bg,Theme.Card,0.45f);
    Color fill=Theme.Mix(Theme.Mix(restFill,Theme.Card,hoverA.Value),Theme.NeutralPressed,downA.Value);
    Color edge=Theme.Mix(Color.FromArgb(0,Theme.Divider),Theme.Line,hoverA.Value);
    using(var p=Theme.Round(rf,Theme.RadiusCtrl*k)){
     using(var b=new SolidBrush(fill))g.FillPath(b,p);
     if(hoverA.Value>0.02f){using var pen=new Pen(edge,1f);g.DrawPath(pen,p);}
    }

    float badgeSz=30*k,inX=10*k,by=(Height-badgeSz)/2f;
    var badgeRect=new RectangleF(inX,by,badgeSz,badgeSz);
    if(MarkKind==Mark.Telegram){
     float tgSz=26*k;
     Branding.DrawTelegram(g,new RectangleF(inX+(badgeSz-tgSz)/2f,(Height-tgSz)/2f,tgSz,tgSz));
    }else{
     Color tileBg=Theme.Mix(Theme.Card,Theme.Raised,0.5f+0.5f*hoverA.Value);
     using(var bp=Theme.Round(badgeRect,8*k)){
      using(var bb=new SolidBrush(tileBg))g.FillPath(bb,bp);
      using(var bpen=new Pen(Theme.Mix(Theme.Divider,Theme.Line,hoverA.Value),1f))g.DrawPath(bpen,bp);
     }
     float iconSz=18*k;
     Color iconInk=Theme.Mix(Theme.TextSub,Theme.Text,0.55f+0.45f*hoverA.Value);
     DrawGitHubMark(g,new RectangleF(inX+(badgeSz-iconSz)/2f,(Height-iconSz)/2f,iconSz,iconSz),iconInk);
    }

    int left=(int)Math.Round(inX+badgeSz+12*k);
    var titleFont=Theme.CachedPaintFont(Theme.LinkTitlePt,k,true);
    RowKit.Texts(g,Text,sub,titleFont,new Rectangle(left,0,Math.Max(1,(int)(Width-left-32*k)),Height),Theme.Text,Theme.Muted,k);

    Color arrInk=Theme.Mix(Theme.Muted,Theme.Text,hoverA.Value);
    using(var ap=new Pen(arrInk,1.5f*k){StartCap=LineCap.Round,EndCap=LineCap.Round,LineJoin=LineJoin.Round}){
     float aw=6.5f*k,ax=Width-14*k-aw,ay=Height/2f-aw/2f;
     g.DrawLine(ap,ax,ay+aw,ax+aw,ay);
     g.DrawLines(ap,new[]{new PointF(ax+1.6f*k,ay),new PointF(ax+aw,ay),new PointF(ax+aw,ay+4.9f*k)});
    }
    if(ShowFocusCues)Theme.FocusRing(g,this,Theme.RadiusCtrl);
   }
   static void DrawGitHubMark(Graphics g,RectangleF r,Color ink) {
    float s=r.Width/16f;
    var sv=g.Save();g.TranslateTransform(r.X,r.Y);g.ScaleTransform(s,s);
    using var p=new GraphicsPath();
    p.AddArc(1.0f,1.0f,14.0f,14.0f,112f,316f);
    using var pen=new Pen(ink,1.55f){StartCap=LineCap.Round,EndCap=LineCap.Round,LineJoin=LineJoin.Round};
    g.DrawPath(pen,p);
    g.DrawBezier(pen,5.7f,14.4f,5.7f,12.2f,5.7f,11.6f,6.4f,11.0f);
    g.DrawBezier(pen,10.3f,14.4f,10.3f,12.2f,10.3f,11.6f,9.6f,11.0f);
    g.DrawBezier(pen,6.4f,11.0f,4.1f,10.6f,3.5f,9.2f,3.5f,7.2f);
    g.DrawBezier(pen,3.5f,7.2f,3.5f,6.1f,3.9f,5.3f,4.5f,4.7f);
    g.DrawLine(pen,4.5f,4.7f,4.8f,3.3f);
    g.DrawLine(pen,4.8f,3.3f,6.2f,4.1f);
    g.DrawLine(pen,6.2f,4.1f,9.8f,4.1f);
    g.DrawLine(pen,9.8f,4.1f,11.2f,3.3f);
    g.DrawLine(pen,11.2f,3.3f,11.5f,4.7f);
    g.DrawBezier(pen,11.5f,4.7f,12.1f,5.3f,12.5f,6.1f,12.5f,7.2f);
    g.DrawBezier(pen,12.5f,7.2f,12.5f,9.2f,11.9f,10.6f,9.6f,11.0f);
    g.Restore(sv);
   }
  }
 }
}
