using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Drawing;
using System.Linq;
using System.Net;
using System.Runtime.InteropServices;
using System.Threading;
using System.Threading.Tasks;
using System.Windows.Forms;

namespace AGDNS {
 public sealed partial class MainForm:Form {
  // Retired: the provider of a bridge that is still applied but is no longer in the catalog; shown so the field names the real provider, never connected again.
  sealed class ProfileItem{public string Name,Label,Template,Slot,CustomId;public string SelectionId=>Custom?(string.IsNullOrEmpty(CustomId)?AppSettings.CustomProfileId:CustomId):Name;public string[] Servers;public bool Custom,Experimental,Reserve,Retired;
   public ProfileSpec ToSpec()=>new ProfileSpec{Id=SelectionId,Slot=Slot,Template=Template,Servers=Servers,Custom=Custom,Experimental=Experimental,Reserve=Reserve};}
  const int W=376,H=564,ChromeH=34,HeaderH=8,NavH=54,PageBottom=468;
  const int TabBridge=0,TabBench=1,TabPatch=2,TabSettings=3,TabInfo=4;
  const string Credit="@narechiyaprincess";
  [DllImport("uxtheme.dll",CharSet=CharSet.Unicode)]static extern int SetWindowTheme(IntPtr hwnd,string app,string ids);
  [DllImport("dwmapi.dll")]static extern int DwmSetWindowAttribute(IntPtr hwnd,int attr,ref int value,int size);

  bool hideOnStart;
  readonly int uiThreadId;
  bool OnUiThread=>Environment.CurrentManagedThreadId==uiThreadId;
  readonly AppSettings settings;   // a render run and the self-test start from defaults: the owner's own choices (browser, own provider, profile) must not change what they check
  readonly List<ProfileItem> profiles=new List<ProfileItem>();
  sealed class DoubleBufferedPanel:Panel{
   public DoubleBufferedPanel(){SetStyle(ControlStyles.AllPaintingInWmPaint|ControlStyles.OptimizedDoubleBuffer|ControlStyles.ResizeRedraw,true);}
  }
  readonly ToastOverlay updateToast=new ToastOverlay{Visible=false};
  readonly UpdateBanner updateBanner=new UpdateBanner{Visible=false};
  System.Windows.Forms.Timer updateTimer;
  bool updateBalloonPending;
  readonly Panel[] pages=new Panel[NavBar.Count];
  readonly ContextLabel subLabel=new ContextLabel();readonly Label statusLabel=new Label(),benchStatus=new Label();
  // The texts under the logo are kept as functions, so a change of language writes them again in the new language (no engine call, no state change).
  Func<string> titleFn,detailFn,benchFn,connectionOutcomeFn;
  static readonly Func<string> FindingProviderTitle=()=>L.T("Ищу рабочего провайдера…");

     // when set, replaces the profile line under the status (message text + one action from the code table)

  string addrSource="";   // Source of the active bridge addresses, shown in «Подробнее».
  readonly LogoBox bigLogo=new LogoBox();
  readonly PillButton bridge=new PillButton(),checkDnsBtn=new PillButton(),switchProfileBtn=new PillButton(),diagBtn=new PillButton(),doctorBtn=new PillButton(),copyBtn=new PillButton(),clearBtn=new PillButton(),benchRun=new PillButton();
  // Scope of the bridge on the main page (Antigravity / + Gemini / all of Google) and the language switch in the settings.
  readonly ServicePicker scopeSel=new ServicePicker();readonly Segmented langSel=new Segmented();
  RoundPanel settingsCardA,settingsCardB,betaCard;bool scopeUpdating;readonly PathLabel prevCopy=new PathLabel();readonly PillButton prevDelete=new PillButton();readonly LinkRow browserRow=new LinkRow(),customProfilesRow=new LinkRow(),langRow=new LinkRow(),betaRow=new LinkRow(),resetSettingsRow=new LinkRow();
  readonly ToggleRow tgBetaFeatures=new ToggleRow(),tgBetaAutoReserve=new ToggleRow(),tgBetaHideExperimental=new ToggleRow();readonly ToolTip betaTip=Theme.CreateToolTip(8000);
  readonly ToggleRow tgBetaLogs=new ToggleRow(),tgBetaLocalProxy=new ToggleRow(),tgBetaDnsRelay=new ToggleRow(),tgBetaBuildWatcher=new ToggleRow();
  readonly PillButton openBetaCenterBtn=new PillButton();
  BetaServiceController betaSvc;
  Label betaPreviewLabel;
  readonly PillSelect profileSelect=new PillSelect();
  // Ping of the working bridge (shown in the profile field): measured in the background, read-only; never while an operation runs.
  SpeedResult speed;bool speedRunning;string speedKey;
  // Pings of the profiles the list measured (by DoH template): read-only, in the background, at most once per BridgeSpeed.Fresh; shown for a few minutes.
  readonly Dictionary<string,SpeedResult> pings=new Dictionary<string,SpeedResult>(DohTemplatePolicy.Comparer);bool pingsRunning;
  readonly HashSet<string> pingPending=new HashSet<string>(DohTemplatePolicy.Comparer);   // templates being measured now: their rows show an ellipsis instead of a dash
  System.Windows.Forms.Timer pingTimer;
  static readonly TimeSpan PingShown=TimeSpan.FromMinutes(5);string[] activeServers=new string[0],activeTargets=new string[0];string activeTemplate;
  readonly IReadOnlyUiServices readUi;
  readonly IDiagnosticUiServices diagnosticUi;

  // "Подробнее": one in-window panel for provider notes, the last operation's text/action and the manual recovery steps (instead of tooltips).
  RoundPanel detailsPanel,detailsBody;TextBox detailsBox;DarkVScrollBar detailsScroll;Label detailsTitle;readonly PillButton detailsClose=new PillButton(),detailsCopy=new PillButton(),detailsResolve=new PillButton();
  LinkLabel detailsLink;string lastCode="",lastInstruction,lastFailureReason;bool checksPassed,recoveryNeeded,altHostsActive,altHostsDrifted,hasConflictBackup;bool evidenceUncertain;long evidenceSerial;DateTime networkEvidenceUtc;
  readonly ToggleRow tgFailover=new ToggleRow(),tgAutoUpdate=new ToggleRow();   // «Настройки» / «Программа» (formerly in the details panel)
  readonly ToggleRow tgAutostart=new ToggleRow(),tgCloseTray=new ToggleRow(),tgQuiet=new ToggleRow(),tgNotify=new ToggleRow(),tgElevated=new ToggleRow();
  HealthOptions healthOptions;
  readonly RichTextBox logBox=new RichTextBox();
  readonly NavBar nav=new NavBar();
  readonly BenchTable bench=new BenchTable();
  readonly System.Windows.Forms.Timer benchTimer=new System.Windows.Forms.Timer{Interval=400};
  System.Windows.Forms.Timer benchCooldownTimer;
  NotifyIcon tray;ToolStripMenuItem trayToggle,trayStatus,trayFix,trayOpen,trayExit;string detailsProfile,detailsExtra;Icon iconOn,iconOff,trayOff;
  readonly Dictionary<(bool Active,TrayState State,int Size),Icon> trayDots=new Dictionary<(bool,TrayState,int),Icon>();   // the tray icon per state and icon size, made once and reused (GDI handles are few)
  // 1.5-1 tray health check (read-only, no UAC; "Починить" is always the user's click) and 1.5-2 support report.
  readonly PillButton fixBtn=new PillButton(),reportBtn=new PillButton();
  // another catalog profile that passed the check when the current one has no usable address; offered, never applied by itself.
  SwitchOffer offer;readonly PillButton altBtn=new PillButton();
  readonly FailoverGuard failover=new FailoverGuard();   // in memory: the cooldown and the offer limit restart with the program
  HealthScheduler healthSched;HealthMonitor healthMon;HealthReport health,lastCheck;System.Windows.Forms.Timer healthTimer;CancellationTokenSource healthCts;RouteWatcher routeWatcher;bool healthRunning;string lastNotifiedCode;long providerEvidenceRevision=-1;long lastFallbackNetworkCheckMs;
  OperationHistory history;
  (int Code,string Output) lastDiagnosis=(-1,null);
  CancellationTokenSource currentCts,benchCts;
  string last="";bool busy,needsRestore,known,isActive,exiting,autostartUpdating,benchRunning;DateTime lastStatus=DateTime.MinValue,benchStarted,benchCooldownUntil=DateTime.MinValue;
  BenchRun lastBench;bool lastBenchStale;int benchDone;string benchNetwork;

  // The live journal read is fixed; the stand supplies its override through an erased partial.

  // The user's own operation settles the state: a stale drift (or a disconnect the automation would undo) must not linger.

  ProfileItem Current=>profiles[Math.Max(0,Math.Min(profiles.Count-1,profileSelect.SelectedIndex))];

  string DisplayProfile(string id)=>profiles.FirstOrDefault(p=>p.SelectionId==id)?.Name??id;

#if TESTS
  [System.ComponentModel.Browsable(false),System.ComponentModel.DesignerSerializationVisibility(System.ComponentModel.DesignerSerializationVisibility.Hidden)]
  internal Func<List<CustomProfileEntry>> CustomProfilesSourceForTests { get; set; }
#endif
  void BuildProfiles(){
   profiles.Clear();
   bool hideExperimental=settings!=null&&settings.BetaFeaturesEnabled&&settings.BetaHideExperimentalProfiles;
   foreach(var p in ProfileCatalog.BuiltIn.Profiles){
    if(hideExperimental&&p.Experimental&&!string.Equals(p.Id,settings.Profile,StringComparison.OrdinalIgnoreCase))continue;
    profiles.Add(new ProfileItem{Name=p.Id,Label=p.Label+(p.Experimental?L.T("  ·  эксп."):p.Reserve?L.T("  ·  резерв"):""),Slot=p.Slot,Servers=p.Servers,Template=p.Template,Experimental=p.Experimental,Reserve=p.Reserve});
   }
   List<CustomProfileEntry> customs=null;
#if TESTS
   if(CustomProfilesSourceForTests!=null)customs=CustomProfilesSourceForTests();
   else
#endif
   if(windowSession!=null&&windowSession.Interactive){
    if(settings!=null&&!string.IsNullOrWhiteSpace(settings.CustomTemplate)&&!UpdateChecker.UpdateAckPending){
     var migrated=CustomProfileStore.MigrateFromLegacySettings(settings);
     if(migrated!=null){
      if(settings.Profile==AppSettings.CustomProfileId)settings.Profile=migrated.Id;
      settings.CustomName="";settings.CustomServers="";settings.CustomTemplate="";
      settings.Save();
     }
    }
    customs=CustomProfileStore.Load();
   }
   if(customs!=null){
    foreach(var c in customs){
     profiles.Add(new ProfileItem{Name=c.Name,CustomId=c.Id,Label=c.Name+L.T("  ·  свой"),Slot="U",Servers=c.Servers??Array.Empty<string>(),Template=c.Template,Custom=true});
    }
   }
   profileSelect.Items.Clear();foreach(var p in profiles)profileSelect.Items.Add(p.Label);
   profileSelect.IsReserve=i=>i>=0&&i<profiles.Count&&profiles[i].Reserve;
   RebuildBenchRows();
  }
  int AddRetiredItem(string name,string template){
   int at=profiles.FindIndex(p=>p.Retired&&p.Template==template);if(at>=0)return at;
   profiles.Add(new ProfileItem{Name=name,Label=name+L.T("  ·  вне каталога"),Template=template,Servers=new string[0],Experimental=true,Retired=true});profileSelect.Items.Add(profiles[^1].Label);
   Log("Мост подключён через «"+name+"», которого больше нет в каталоге. Его можно отключить; для нового подключения выберите другой профиль.");
   return profiles.Count-1;
  }
  void DropRetiredItems(){BuildProfiles();int i=profiles.FindIndex(p=>p.SelectionId==settings.Profile);profileSelect.SetSelectedSilently(i<0?0:i);}
  // a custom profile needs only the DoH URL. The name defaults to the host; IPs are an optional advanced field (without them the addresses are found at connect time).
  internal static bool TryParseCustom(string name,string servers,string template,out string[] srv,out string tmpl,out string error,out string finalName){
   srv=null;tmpl=null;error=null;finalName=null;
   if(!Uri.TryCreate((template??"").Trim(),UriKind.Absolute,out var uri)||uri.Scheme!=Uri.UriSchemeHttps||IPAddress.TryParse(uri.IdnHost,out _)){error=L.T("DoH-ссылка должна начинаться с https:// и содержать имя хоста, а не IP.");return false;}
   string nm=string.IsNullOrWhiteSpace(name)?uri.IdnHost:name.Trim();
   if(nm.Length>28||nm.Any(c=>char.IsControl(c)||c=='"')){error=L.T("Название не должно быть длиннее 28 символов и содержать кавычки или управляющие символы.");return false;}
   var parts=(servers??"").Split(new[]{',',';',' ','\r','\n'},StringSplitOptions.RemoveEmptyEntries);
   if(parts.Length>4){error=L.T("Можно указать не больше 4 IP-адресов.");return false;}
   var list=new List<string>();
   foreach(var p in parts){if(!IPAddress.TryParse(p.Trim('[',']'),out var ip)||!Program.PublicIp(ip.ToString())){error=L.T("Неверный или непубличный IP-адрес: ")+p;return false;}list.Add(ip.ToString());}
   srv=list.ToArray();tmpl=uri.AbsoluteUri;finalName=nm;return true;
  }

  Label MakeLabel(string text,Color color,Font font,Rectangle r,ContentAlignment a=ContentAlignment.TopLeft){return new Label{Text=text,ForeColor=color,Font=font,BackColor=Color.Transparent,AutoSize=false,Bounds=r,TextAlign=a};}
  RoundPanel Card(Panel page,int x,int y,int w,int h){var c=new RoundPanel{Bounds=new Rectangle(x,y,w,h)};page.Controls.Add(c);return c;}
  void ReportUiActionError(Exception e){
   try{LogEvent(L.T("Не удалось выполнить действие"),"UI action failed: "+(e?.GetType().Name??"Exception")+": "+(e?.Message??""),"ERR");}catch{}
   if(!IsDisposed)CompactDialog.Alert(this,Text,L.T("Не удалось выполнить действие. Подробности сохранены в журнале."),danger:true);
  }
  void Btn(Control parent,PillButton b,string text,Rectangle r,Color fill,Action onClick){b.Text=text;b.Bounds=r;b.SetFill(fill);parent.Controls.Add(b);b.Click+=(_,__)=>{try{onClick();}catch(Exception e){ReportUiActionError(e);}};}
  void BtnAsync(Control parent,PillButton b,string text,Rectangle r,Color fill,Func<Task> onClick){b.Text=text;b.Bounds=r;b.SetFill(fill);parent.Controls.Add(b);b.Click+=async(_,__)=>{try{await onClick();}catch(Exception e){ReportUiActionError(e);}};}

  MainForm(IUiSession session,bool startHidden) {
   uiThreadId=Environment.CurrentManagedThreadId;
   PerfLog.Mark("form ctor begin");windowSession=session??throw new ArgumentNullException(nameof(session));settings=windowSession.LoadSettings()??throw new InvalidOperationException("UI_SESSION_SETTINGS_REQUIRED");string loadedProfile=settings.Profile;settings.NormalizeProfileIdentity();UiDiag.Enabled=windowSession.Interactive;hideOnStart=startHidden&&windowSession.Interactive&&settings.StartHidden;
   if(windowSession.Interactive){Program.Core=settings.Core||!(settings.EffectiveCore||settings.Gemini||settings.Google);Program.Gemini=settings.Gemini;Program.Ide=settings.Ide;Program.Cli=settings.Cli;Program.Google=settings.Google;L.En=settings.Language=="en";}
   browserUi=windowSession.CreateBrowserServices()??throw new InvalidOperationException("UI_SESSION_BROWSER_REQUIRED");
   readUi=windowSession.CreateReadOnlyServices()??throw new InvalidOperationException("UI_SESSION_READ_REQUIRED");
   diagnosticUi=windowSession.CreateDiagnosticServices(ShowReportPreview)??throw new InvalidOperationException("UI_SESSION_DIAGNOSTIC_REQUIRED");

   Motion.Configure(windowSession.Interactive,settings.AnimationsEnabled);   // smoke renders and self-tests see final states; Windows "Show animations" off = no motion
   if(windowSession.Interactive){
    Microsoft.Win32.SystemEvents.UserPreferenceChanged+=OnUserPreferenceChanged;
    Microsoft.Win32.SystemEvents.PowerModeChanged+=OnPowerModeChanged;
   }
   history=new OperationHistory(windowSession.HistoryPath);
   SuspendLayout();
   AutoScaleDimensions=new SizeF(96f,96f);AutoScaleMode=AutoScaleMode.Dpi;
   Text="AGDNS";FormBorderStyle=FormBorderStyle.None;MaximizeBox=false;SizeGripStyle=SizeGripStyle.Hide;ClientSize=new Size(W,H);BackColor=Theme.Bg;ForeColor=Theme.Text;Font=Theme.F(10);StartPosition=FormStartPosition.CenterScreen;DoubleBuffered=true;
   // A render or self-test window opens off the visible desktop and never activates: the cursor, a click or the focus of whoever works at the
   // computer must not hover, scroll or press anything in it (that made UI checks fail at random). Rendering uses DrawToBitmap, not the screen.
   windowSession.ConfigureWindow(this);
   iconOn=Branding.IconSet(true);iconOff=Branding.IconSet(false);Icon=iconOff;

   // No page has a header: the bar below says where you are, and the logo is on the main page and in the window icon.
   for(int i=0;i<pages.Length;i++){
    var pg=i==TabBridge?(Panel)new BridgeHeroPage{BackColor=Theme.Bg}:new DoubleBufferedPanel{BackColor=Theme.Bg};
    pages[i]=pg;
    pg.HandleCreated+=(sender,__)=>{try{SetWindowTheme(((Control)sender).Handle,"DarkMode_Explorer",null);}catch{}};
    pg.Paint+=(sender,e)=>{if(!WindowsCapabilities.SupportsDwmBorderColor){var c=(Control)sender;using var pen=new Pen(Theme.Line,1f);e.Graphics.DrawLine(pen,0,0,0,c.Height-1);e.Graphics.DrawLine(pen,c.Width-1,0,c.Width-1,c.Height-1);}};
    Controls.Add(pg);
   }
   nav.Bounds=new Rectangle(0,H-NavH,W,NavH);
   ((Control)nav).Paint+=(_,e)=>{if(!WindowsCapabilities.SupportsDwmBorderColor){using var pen=new Pen(Theme.Line,1f);e.Graphics.DrawLine(pen,0,0,0,nav.Height-1);e.Graphics.DrawLine(pen,nav.Width-1,0,nav.Width-1,nav.Height-1);e.Graphics.DrawLine(pen,0,nav.Height-1,nav.Width-1,nav.Height-1);}};
   Controls.Add(nav);Controls.Add(updateBanner);Controls.Add(updateToast);BuildChrome();
   BuildProfiles();BuildMain(pages[TabBridge]);BuildBench(pages[TabBench]);BuildSettings(pages[TabSettings]);BuildLogs();BuildPatch(pages[TabPatch]);BuildInfo(pages[TabInfo]);BuildBeta(pages[TabSettings]);BuildDetails();BuildBrowserPanel();BuildServiceStatus(pages[TabBridge]);
   CapturePageFonts();RememberPageWidths();ApplyTab();

   int idx=profiles.FindIndex(p=>p.SelectionId==settings.Profile);
   if(idx<0){
    settings.Profile=ProfileCatalog.BuiltIn.Default;
    idx=profiles.FindIndex(p=>p.SelectionId==settings.Profile);
   }
   profileSelect.SetSelectedSilently(idx<0?0:idx);UpdateDetailsText();
   if(settings.Profile!=loadedProfile&&!string.IsNullOrWhiteSpace(loadedProfile))Log("Профиль «"+loadedProfile+"» недоступен; выбран «"+settings.Profile+"».");
   profileSelect.SelectedIndexChanged+=async(_,__)=>{try{string prevId=settings.Profile;int prevIdx=profiles.FindIndex(p=>p.SelectionId==prevId);offer=null;connectionOutcomeFn=null;lastCheck=null;if(health?.Code==HealthMonitor.ProviderDown)health=null;settings.Profile=Current.SelectionId;SaveSettings();UpdateDetailsText();MarkSelectedRow();LogProfileNotes(Current);await ApplyChosenProfileAsync(prevIdx,prevId);}catch(Exception ex){if(!IsDisposed)Log("Ошибка: "+ex.Message);}};
   nav.SelectedChanged+=(_,__)=>{MarkSelectedRow();ApplyTab();};

   if(windowSession.Interactive&&string.IsNullOrWhiteSpace(settings.AutostartPath)&&!UpdateChecker.UpdateAckPending)AutostartHelper.RepointIfMissing(Environment.ProcessPath);
   try{autostartUpdating=true;tgAutostart.Checked=AutostartHelper.IsEnabled(AutostartExe);}catch{tgAutostart.Checked=false;}finally{autostartUpdating=false;}
   UpdateAutostartNote();
   tgCloseTray.Checked=settings.CloseToTray;tgQuiet.Checked=settings.StartHidden;tgNotify.Checked=settings.Notify;scopeSel.SetOn(Program.Core,Program.Gemini,Program.Cli,Program.Ide,Program.Google);langSel.SelectedIndex=L.En?1:0;
   tgBetaFeatures.Checked=settings.BetaFeaturesEnabled;tgBetaAutoReserve.Checked=settings.BetaAutoReserve;tgBetaHideExperimental.Checked=settings.BetaHideExperimentalProfiles;
   SyncBetaQuickTogglesFromSettings();UpdateBetaToggleState();
   tgAutostart.CheckedChanged+=(_,__)=>OnAutostartToggled();
   elevatedBackend=windowSession.CreateElevatedBackend();InitializeElevatedBackendForTests();tgElevated.CheckedChanged+=(_,__)=>OnElevatedToggled();RefreshElevatedStartup();
   tgCloseTray.CheckedChanged+=(_,__)=>{settings.CloseToTray=tgCloseTray.Checked;SaveSettings();};
   tgQuiet.CheckedChanged+=(_,__)=>{settings.StartHidden=tgQuiet.Checked;SaveSettings();};
   tgNotify.CheckedChanged+=(_,__)=>{settings.Notify=tgNotify.Checked;SaveSettings();};
   scopeSel.SelectionChanged+=(_,__)=>OnScopeSelected();
   langSel.SelectedIndexChanged+=(_,__)=>OnLanguageSelected();
   tgBetaFeatures.CheckedChanged+=(_,__)=>OnBetaFeatureToggled();
   tgBetaAutoReserve.CheckedChanged+=(_,__)=>{if(betaTogglesUpdating)return;settings.BetaAutoReserve=tgBetaAutoReserve.Checked;SaveSettings();};
   tgBetaHideExperimental.CheckedChanged+=(_,__)=>{if(betaTogglesUpdating)return;settings.BetaHideExperimentalProfiles=tgBetaHideExperimental.Checked;SaveSettings();RebuildProfilesPreservingSelection();};
   WireBetaQuickToggleEvents();
   benchTimer.Tick+=(_,__)=>UpdateBenchStatus();
   bench.RowClicked+=r=>InspectBenchRow(r);   // inspecting a benchmark row never mutates settings or active DNS
   if(windowSession.Interactive)LoadBenchHistory();

   ResumeLayout(false);
   if(windowSession.InitiallyKnown)known=true;
   UpdateButtons();
   if(windowSession.Interactive){
    InitTray();Log("Приложение запущено");ShowJournalHint();ShowCrashNotice();ShowUpdateNotice();InitHealth();RestoreWindowPosition();
    InitBetaServicesIfEnabled();
    _=Task.Run(()=>UpdateChecker.CleanupStaleStageDirectories());
    startupTimer=new System.Windows.Forms.Timer{Interval=50};startupTimer.Tick+=async(_,__)=>{var st=startupTimer;startupTimer=null;if(st!=null){st.Stop();st.Dispose();}if(IsDisposed||Disposing)return;try{ShowLaunchEnvironmentNotice();await RefreshStatus();_=CheckUpdatesOnLaunchAsync();}catch(Exception ex){if(!IsDisposed)Log("Ошибка: "+ex.Message);}};startupTimer.Start();
    updateTimer=new System.Windows.Forms.Timer{Interval=15*60*1000};updateTimer.Tick+=(_,__)=>{if(!IsDisposed&&!Disposing)_=CheckUpdatesPeriodicAsync();};updateTimer.Start();
    Activated+=async(_,__)=>{if(pages[TabBridge] is BridgeHeroPage hp)hp.SetWindowActive(true);nav?.SetWindowActive(true);UpdatePrecisionProfile();if(isActive)_=MeasureSpeedAsync(false);if(!busy&&(isActive||needsRestore||altHostsActive||recoveryNeeded||!known)&&(DateTime.UtcNow-lastStatus).TotalSeconds>20){try{await RefreshStatus();}catch(Exception ex){if(!IsDisposed)Log("Ошибка: "+ex.Message);}}};
    Deactivate+=(_,__)=>{if(pages[TabBridge] is BridgeHeroPage hp)hp.SetWindowActive(false);nav?.SetWindowActive(false);};
    // Keep only the active bridge's ping fresh while the window is visible; list rows refresh on open/expand so idle windows do not spam shared proxies.
    pingTimer=new System.Windows.Forms.Timer{Interval=60000};pingTimer.Tick+=(_,__)=>{if(!Visible||WindowState==FormWindowState.Minimized)return;if(isActive)_=MeasureSpeedAsync(false);};pingTimer.Start();
   }else windowSession.InitializePresentation(this);
   FormClosing+=OnFormClosing;PerfLog.Mark("form ctor end");
  }

  void ApplyTab(){
   var tabClock=PerfLog.On?Stopwatch.StartNew():null;int sel=nav.Selected;if(!restoringDiagnosticTab)diagnosticReturnTab=null;if(diagnosticPanel!=null){doctorCts?.Cancel();diagnosticPanel.Visible=false;}if(logsPanel!=null)logsPanel.Visible=false;if(changelogPanel!=null)changelogPanel.Visible=false;if(detailsPanel!=null)detailsPanel.Visible=false;if(browserPanel!=null)CloseBrowserPanel(false);LeaveOverlayFocus();
   if(sel!=TabSettings&&betaOpen)ShowBetaSettings(false);
   float s=LayoutScale;   // layout units were scaled by AutoScale after construction
   for(int i=0;i<pages.Length;i++){
    pages[i].Visible=i==sel;
    pages[i].Bounds=i==TabBridge?new Rectangle(0,(int)Math.Round(ChromeH*s),(int)Math.Round(W*s),(int)Math.Round((PageBottom+HeaderH)*s)):new Rectangle(0,(int)Math.Round((ChromeH+HeaderH)*s),(int)Math.Round(W*s),(int)Math.Round((PageBottom-HeaderH)*s));
   }
   FitServiceViewport();
   int toastPad=(int)Math.Round(14*s),toastH=(int)Math.Round(34*s);
   int toastAnchor=updateBanner!=null&&updateBanner.Visible?updateBanner.Top:nav.Top;
   updateToast.SetBounds(toastPad,Math.Max(toastPad,toastAnchor-toastH-toastPad),Math.Max(1,ClientSize.Width-2*toastPad),toastH);
   if(updateToast.Visible)updateToast.BringToFront();
   if(sel==TabPatch)OnPatchTabEntered();
   if(tabClock!=null){long ms=tabClock.ElapsedMilliseconds;PerfLog.Mark("tab "+sel+" applied in "+ms+" ms");EventHandler idle=null;idle=(_,__)=>{Application.Idle-=idle;PerfLog.Mark("tab "+sel+" idle after "+tabClock.ElapsedMilliseconds+" ms");};Application.Idle+=idle;}
  }

  // Layout metrics for the Bridge tab: vertical rhythm under the hero card.
  const int HeroY=6,LogoY=16,LogoS=58,StatusY=78,MainY=132,MainH=38,CapH=14,CapGap=5,ScopeCapY=196,ScopeY=ScopeCapY+CapH+CapGap,ScopeH=64,ProfileCapY=ScopeY+ScopeH+12,ProfileY=ProfileCapY+CapH+CapGap,SecondY=422,SecondH=22,ProfileCardFullH=175,CardHeaderH=36;   // the hero card sits above services and telemetry with balanced vertical rhythm
  readonly Label profileCaption=new MetricLabel(),scopeCaption=new MetricLabel();

  readonly List<BenchRow> benchRows=new List<BenchRow>();

  // What goes through the bridge: any of Antigravity, Gemini and the browser (Google suffixes), in any combination; the hosts and suffixes themselves come from the catalog
  [Flags]internal enum BridgeScope{None=0,Core=1,Gemini=2,Google=4,Ide=8,Cli=16,CoreGemini=Core|Gemini,CoreGoogle=Core|Google,GeminiGoogle=Gemini|Google,All=Core|Gemini|Google|Ide|Cli}

  // Tracks an in-flight browser prompt / scope apply transition so the picker ignores concurrent clicks.
  bool scopeApplying;

  // Retained for legacy autostart UI contract tests; never added to the Settings page.
  readonly LinkRow autostartRow=new LinkRow();

  bool settingsLayingOut;

  // Startup with administrator rights: one Windows confirmation creates a logon task for a protected copy; off = the task is deleted.
  readonly IElevatedStartupBackend elevatedBackend;ElevatedStartupInfo elevatedInfo;bool elevatedUpdating,elevatedBusy;int elevatedRevision;

  RegisteredWaitHandle showRegistration;

  internal float LayoutScale=>IsHandleCreated?DeviceDpi/96f:1f;

  readonly CancellationTokenSource lifeCts=new CancellationTokenSource();
  bool checking,refreshing;int opSerial;
  string seenNetwork;
  bool reportRunning;CancellationTokenSource reportCts;
 }
}
