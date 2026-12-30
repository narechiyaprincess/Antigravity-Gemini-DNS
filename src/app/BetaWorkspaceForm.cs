using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Drawing;
using System.Drawing.Drawing2D;
using System.Globalization;
using System.IO;
using System.Linq;
using System.Net;
using System.Runtime.InteropServices;
using System.Text;
using System.Threading;
using System.Threading.Tasks;
using System.Windows.Forms;

namespace AGDNS {
 // Clean-room Beta Center workspace dialog (opened from "Настройки → Бета-функции" when BetaFeaturesEnabled is on).
 // Follows Visual Design Freeze (AGDNS Sans, Theme palette, CompactDialog chrome, auto-measured 96-192 DPI RU/EN layout,
 // zero horizontal scrollbars, background refresh, live service status subscription).
 internal sealed class BetaWorkspaceForm : CompactDialog {
  [DllImport("uxtheme.dll", CharSet = CharSet.Unicode)] static extern int SetWindowTheme(IntPtr hwnd, string app, string ids);

  sealed class StatusDot : Control {
   Color dotColor = Theme.Muted;
   [System.ComponentModel.Browsable(false), System.ComponentModel.DesignerSerializationVisibility(System.ComponentModel.DesignerSerializationVisibility.Hidden)]
   public Color DotColor { get => dotColor; set { if (dotColor != value) { dotColor = value; Invalidate(); } } }
   public StatusDot() {
    SetStyle(ControlStyles.AllPaintingInWmPaint | ControlStyles.OptimizedDoubleBuffer | ControlStyles.UserPaint | ControlStyles.SupportsTransparentBackColor, true);
    SetStyle(ControlStyles.Selectable, false);
    TabStop = false;
    BackColor = Color.Transparent;
   }
   protected override void OnPaint(PaintEventArgs e) {
    e.Graphics.SmoothingMode = SmoothingMode.AntiAlias;
    float d = Math.Max(6f, Math.Min(Width, Height) - 2f);
    float x = (Width - d) / 2f, y = (Height - d) / 2f;
    using var halo = new SolidBrush(Color.FromArgb(52, dotColor));
    e.Graphics.FillEllipse(halo, x - 2f, y - 2f, d + 4f, d + 4f);
    using var b = new SolidBrush(dotColor);
    e.Graphics.FillEllipse(b, x, y, d, d);
   }
  }

  sealed class CardSection {
   public RoundPanel Frame;
   public Panel Card;
   public LinkRow Header;
  }

  sealed class RouteRowUi {
   public Panel Host;
   public Label Name, State, Latency, Counters, Times;
  }

  sealed class ManualPathRowUi {
   public Panel Host;
   public Label PathLabel;
   public PillButton RemoveBtn;
  }

  readonly AppSettings settings;
  readonly BetaServiceController svc;
  readonly Action onSettingsChanged;
  readonly Panel body = new Panel();
  readonly StatusDot statusDot = new StatusDot();
  readonly Label lblStatusBanner = new Label();
  readonly Label lblStatusDetail = new Label();
  readonly Label lblStatusServices = new Label();
  readonly Label lblStatusBlocker = new Label();
  readonly Label lblRoutesEmpty = new Label();
  readonly Panel routesPanel = new Panel();
  readonly List<RouteRowUi> routeRows = new List<RouteRowUi>();
  readonly Label lblDnsValidation = new Label();
  readonly Label lblDnsPoolSummary = new Label();
  readonly Label lblDnsBlocker = new Label();
  readonly Label lblDnsHint = new Label();
  readonly Label lblProxyHint = new Label();
  readonly Label lblProxyDirectNote = new Label();
  readonly Label lblProxyValidation = new Label();
  readonly Label lblBypassResult = new Label();
  readonly Label lblExtNote = new Label();
  readonly Label lblExtStatus = new Label();
  readonly Label lblStatusCode = new Label();
  readonly Label lblHygiene = new Label();
  readonly Label lblEgressResult = new Label();
  readonly Label lblTargets = new Label();
  readonly Label lblManualValidation = new Label();
  readonly Panel manualListPanel = new Panel();
  readonly List<ManualPathRowUi> manualRows = new List<ManualPathRowUi>();
  readonly Label lblReportStatus = new Label();
  readonly TextBox txtReport = new TextBox();
  RoundPanel reportFrame, diagSummaryFrame;
  readonly DarkTextField txtUpstream = new DarkTextField();
  readonly DarkTextField txtBypass = new DarkTextField();
  readonly DarkTextField txtBypassTest = new DarkTextField();
  readonly DarkTextField txtDnsPool = new DarkTextField();
  readonly DarkTextField txtManualPath = new DarkTextField();
  readonly DarkTextField txtDnsOrder = new DarkTextField();
  readonly DarkTextField txtDnsDisabled = new DarkTextField();
  readonly List<CardSection> cards = new List<CardSection>();
  Label headerLabel;
  Panel footerPanel;
  PillButton btnFooterRefresh, btnFooterStopAll, btnFooterClose;
  PillButton btnSaveProxy, btnClearProxy, btnCheckBypass;
  PillButton btnSaveDns;
  PillButton btnOpenExt, btnRemoveExt, btnGuide, btnUnregNm;
  PillButton btnAddInstall, btnBrowseInstall, btnClearInstalls, btnCheckEgress;
  enum SaveSyncResult { SavedAndSynced, SavedSyncFailed, SaveFailed }

  PillButton btnCopyRep, btnSaveRep;
  DarkVScrollBar reportScroll;
  int tabSeq;
  int refreshGen;
  int gateGen;
  bool disposedResources;
  bool layingOut;
  bool svcHooked;
  string lastLoadedMaskedUpstream;
  string lastSyncError;
  bool lastSyncFailedAfterSave;
  bool stoppedUnsavedNotice;
  bool cachedHasUpstream;
  bool storedUpstreamUnreadable;
  Func<string, string> protectUpstream = BetaUpstreamProxy.Protect;
  bool cachedWslDetected;
  BetaGateSnapshot cachedGateSnapshot;
  string cachedHygieneText = "";
  string cachedTargetsText = "";
  string cachedReportText = "";
  int cachedReportGen = -1;
  bool reportReady;
  bool cachedHygieneLoaded;
  string manualPathsKey = "";

  readonly ToggleRow tgLogs = new ToggleRow();
  readonly ToggleRow tgProxy = new ToggleRow();
  readonly ToggleRow tgDoor = new ToggleRow();
  readonly ToggleRow tgDnsRelay = new ToggleRow();
  readonly ToggleRow tgDnsRotate = new ToggleRow();
  readonly ToggleRow tgStrictSys = new ToggleRow();
  readonly ToggleRow tgWatcher = new ToggleRow();
  readonly ToggleRow tgCompactLog = new ToggleRow();
  bool syncing;

  public bool Changed { get; private set; }
  internal bool StoppedUnsaved => stoppedUnsavedNotice;

  static string BetaText(string ru, string en) => L.En ? en : ru;

  static string ErrorCodePart(string raw) {
   string code = (raw ?? "").Trim().ToUpperInvariant();
   int colon = code.IndexOf(':');
   return colon >= 0 ? code.Substring(0, colon) : code;
  }

  static string ProxyInputErrorText(string error) {
   switch (ErrorCodePart(error)) {
    case "EMPTY_PROXY": return BetaText("Прокси: введите адрес прокси.", "Proxy: enter a proxy address.");
    case "UNSUPPORTED_SCHEME": return BetaText("Прокси: используйте схему http:// или https://.", "Proxy: use the http:// or https:// scheme.");
    case "BAD_PROXY_CREDS": return BetaText("Прокси: проверьте логин и пароль — недопустимое кодирование.", "Proxy: check the username and password encoding.");
    case "BAD_PROXY_HOSTPORT": return BetaText("Прокси: укажите хост и порт, например http://host:8080.", "Proxy: enter host and port, for example http://host:8080.");
    case "BAD_PROXY_PORT": return BetaText("Прокси: укажите порт от 1 до 65535.", "Proxy: enter a port from 1 to 65535.");
    case "MISSING_PROXY_PORT": return BetaText("Прокси: добавьте порт после хоста, например :8080.", "Proxy: add a port after the host, for example :8080.");
    case "BAD_PROXY_HOST": return BetaText("Прокси: проверьте хост — без пробелов и управляющих символов.", "Proxy: check the host — no spaces or control characters.");
    default: return BetaText("Прокси: проверьте адрес, логин, пароль и порт.", "Proxy: check the address, username, password and port.");
   }
  }

  static string BypassErrorsText(string[] errors) {
   var parts = new List<string>();
   foreach (string raw in errors ?? Array.Empty<string>()) {
    string msg;
    switch (ErrorCodePart(raw)) {
     case "BAD_IPV6":
     case "BAD_IPV6_TAIL":
      msg = BetaText("проверьте IPv6-адрес и используйте [адрес]:порт", "check the IPv6 address and use [address]:port"); break;
     case "BAD_PORT":
      msg = BetaText("порт должен быть от 1 до 65535", "port must be from 1 to 65535"); break;
     case "BAD_CIDR":
     case "BAD_PREFIX":
      msg = BetaText("проверьте CIDR, например 203.0.113.0/24", "check the CIDR, for example 203.0.113.0/24"); break;
     case "LOOPBACK_FORBIDDEN":
      msg = BetaText("адрес loopback нельзя обходить — уберите 127.0.0.1 или ::1", "loopback cannot be bypassed — remove 127.0.0.1 or ::1"); break;
     case "BAD_DOMAIN":
      msg = BetaText("проверьте домен, например example.com или .example.com", "check the domain, for example example.com or .example.com"); break;
     case "EMPTY_RULE":
      msg = BetaText("пустое правило — удалите лишний разделитель", "empty rule — remove the extra separator"); break;
     default:
      msg = BetaText("проверьте запись — IP, CIDR, домен или домен:порт", "check the entry — IP, CIDR, domain or domain:port"); break;
    }
    if (!parts.Contains(msg)) parts.Add(msg);
    if (parts.Count >= 2) break;
   }
   if (parts.Count == 0) parts.Add(BetaText("проверьте запись — IP, CIDR, домен или домен:порт", "check the entry — IP, CIDR, domain or domain:port"));
   return BetaText("Исключения: ", "Bypass: ") + string.Join("; ", parts);
  }

  static string BypassTargetErrorText(string parseErr) {
   switch (parseErr) {
    case "BAD_PORT": return BetaText("Проверяемое правило: порт должен быть от 1 до 65535.", "Test target: port must be between 1 and 65535.");
    case "BAD_IPV6": return BetaText("Проверяемое правило: некорректный адрес IPv6 — используйте [адрес]:порт.", "Test target: invalid IPv6 address — use [address]:port.");
    case "BAD_HOST": return BetaText("Проверяемое правило: введите корректный IP или домен[:порт].", "Test target: enter a valid IP or domain[:port].");
    default: return BetaText("Проверяемое правило: введите корректный IP или домен[:порт].", "Test target: enter a valid IP or domain[:port].");
   }
  }

  static string DnsPoolErrorsText(string[] errors) {
   var parts = new List<string>();
   foreach (string raw in errors ?? Array.Empty<string>()) {
    string code = ErrorCodePart(raw);
    string msg;
    if (code == "MAX_8_CUSTOM_ENTRIES") msg = BetaText("можно указать не больше 8 своих серверов — удалите лишние", "at most 8 custom servers are allowed — remove extras");
    else if (code == "NON_PUBLIC_IP") msg = BetaText("IP-адрес должен быть публичным — замените частный, loopback или служебный", "the IP address must be public — replace private, loopback or reserved addresses");
    else if (code == "INVALID_PORT") msg = BetaText("порт должен быть от 1 до 65535", "port must be from 1 to 65535");
    else if (code == "AMBIGUOUS_DOH_HOST") msg = BetaText("на одном хосте укажите один DoH-адрес — удалите лишний путь или порт", "use one DoH endpoint per host — remove the extra path or port");
    else if (code == "INVALID_CUSTOM_DNS") msg = BetaText("проверьте запись — укажите публичный IPv4, https:// DoH или tls:// DoT", "check the entry — use a public IPv4, https:// DoH or tls:// DoT");
    else msg = BetaText("проверьте запись сервера", "check the server entry");
    if (!parts.Contains(msg)) parts.Add(msg);
    if (parts.Count >= 3) break;
   }
   if (parts.Count == 0) parts.Add(BetaText("проверьте запись сервера", "check the server entry"));
   return BetaText("DNS-серверы: ", "DNS servers: ") + string.Join("; ", parts);
  }

  static string DnsUnknownCodesText(bool inOrder, bool inDisabled) {
   string whereRu = inOrder && inDisabled ? "в полях «Приоритеты» и «Заблокированные»" : inOrder ? "в поле «Приоритеты»" : "в поле «Заблокированные»";
   string whereEn = inOrder && inDisabled ? "in Preferred and Disabled" : inOrder ? "in Preferred" : "in Disabled";
   return BetaText("DNS-серверы: неизвестный код " + whereRu + ". Исправьте код или удалите его.",
    "DNS servers: unknown ID " + whereEn + ". Fix or remove the ID.");
  }

  Point ControlViewportPoint(Control c) {
   if (c == null) return Point.Empty;
   try {
    if (body.IsHandleCreated && c.IsHandleCreated) return body.PointToClient(c.PointToScreen(Point.Empty));
   } catch { }
   int y = 0;
   for (Control cur = c; cur != null && cur != body; cur = cur.Parent) y += cur.Top;
   return new Point(0, y + body.AutoScrollPosition.Y);
  }

  void EnsureErrorFieldVisible(Control field, Control focus, params Control[] related) {
   if (field == null || field.IsDisposed || !field.Visible) return;
   ReflowCards();
   Point fp = ControlViewportPoint(field);
   int fieldTop = fp.Y, fieldBottom = fp.Y + field.Height;
   int top = fieldTop, bottom = fieldBottom;
   int relTop = int.MaxValue, relBottom = int.MinValue;
   if (related != null) {
    foreach (Control c in related) {
     if (c == null || c.IsDisposed || !c.Visible) continue;
     Point p = ControlViewportPoint(c);
     int cTop = p.Y, cBot = p.Y + c.Height;
     top = Math.Min(top, cTop);
     bottom = Math.Max(bottom, cBot);
     if (c != field) { relTop = Math.Min(relTop, cTop); relBottom = Math.Max(relBottom, cBot); }
    }
   }
   int viewH = body.ClientSize.Height;
   int margin = Math.Max(4, (int)Math.Round(8 * Theme.ScaleOf(this)));
   int usable = Math.Max(1, viewH - 2 * margin);
   bool focusOffscreen = false;
   if (bottom - top > usable) {
    if (relTop < int.MaxValue && relBottom - relTop <= usable) {
     bottom = relBottom;
     top = Math.Max(top, relBottom - usable);
     focusOffscreen = fieldTop < top || fieldBottom > bottom;
    } else {
     top = fieldTop;
     bottom = fieldBottom;
    }
   }
   int currentOffset = -body.AutoScrollPosition.Y;
   int newOffset = currentOffset;
   if (top < margin) newOffset = currentOffset - (margin - top);
   else if (bottom > viewH - margin) newOffset = currentOffset + (bottom - (viewH - margin));
   int maxOffset = Math.Max(0, body.DisplayRectangle.Height - body.ClientSize.Height);
   newOffset = Math.Clamp(newOffset, 0, maxOffset);
   if (focus != null && !focus.IsDisposed && focus.Visible && focus.CanFocus && !focusOffscreen) focus.Focus();
   if (newOffset != currentOffset) {
    body.AutoScrollPosition = new Point(0, newOffset);
    body.PerformLayout();
   }
  }

  static string LoopbackRangeLabel() {
   int count = BetaServiceController.DefaultLoopbackHosts().Count;
   return count <= 1 ? "127.65.71.1:443" : $"127.65.71.1–{count}:443";
  }

  internal BetaWorkspaceForm(AppSettings settings, BetaServiceController svc, Action onSettingsChanged, string clientSummary = "") {
   this.settings = settings ?? throw new ArgumentNullException(nameof(settings));
   this.svc = svc;
   this.onSettingsChanged = onSettingsChanged;

   SuspendLayout();
   AutoScaleDimensions = new SizeF(96, 96);
   AutoScaleMode = AutoScaleMode.Dpi;
   Text = L.T("Настройка бета-функций");
   FormBorderStyle = FormBorderStyle.None;
   ShowInTaskbar = false;
   MaximizeBox = false;
   MinimizeBox = false;
   StartPosition = FormStartPosition.CenterParent;
   ClientSize = new Size(460, 560);
   BackColor = Theme.Bg;
   ForeColor = Theme.Text;
   Font = Theme.FontBody();

   // Build chrome FIRST, then header, footer, body, and order z-index explicitly:
   // WinForms docks from the back (highest z-index) inward, so headerLabel.BringToFront() places it BELOW chromeBar.
   headerLabel = new Label {
    Dock = DockStyle.Top,
    Height = 40,
    Padding = new Padding(14, 8, 14, 4),
    Font = Theme.FontSecondary(),
    ForeColor = Theme.Muted,
    BackColor = Theme.Bg,
    UseMnemonic = false,
    Text = BetaText(
     "Выберите раздел. Эти настройки не меняют DNS Windows.",
     "Choose a section. These settings leave Windows DNS unchanged.")
   };
   Controls.Add(headerLabel);

   footerPanel = new Panel { Dock = DockStyle.Bottom, Height = 50, Padding = new Padding(14, 8, 14, 10), BackColor = Theme.Bg, TabIndex = 1 };
   footerPanel.Paint += (_, e) => { using var pen = new Pen(Theme.Divider); e.Graphics.DrawLine(pen, 0, 0, footerPanel.Width, 0); };
   var footerGrid = new TableLayoutPanel { Dock = DockStyle.Fill, ColumnCount = 3, RowCount = 1, BackColor = Theme.Bg, Margin = Padding.Empty, TabIndex = 0 };
   footerGrid.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 28f));
   footerGrid.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 46f));
   footerGrid.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 26f));
   footerGrid.RowStyles.Add(new RowStyle(SizeType.Percent, 100f));
   btnFooterRefresh = MakeBtn(BetaText("Обновить", "Refresh"), Theme.Raised, () => { lastSyncError = null; RefreshAll(forceBackgroundProbe: true); });
   btnFooterRefresh.Icon = IconKind.Refresh;
   btnFooterStopAll = MakeBtn(BetaText("Остановить службы", "Stop services"), Theme.Raised, StopAllBetaServices);
   btnFooterStopAll.Icon = IconKind.Stop;
   btnFooterClose = MakeBtn(L.T("Закрыть"), Theme.Accent, Close);
   btnFooterRefresh.TabIndex = 0;
   btnFooterStopAll.TabIndex = 1;
   btnFooterClose.TabIndex = 2;
   btnFooterRefresh.Dock = btnFooterStopAll.Dock = btnFooterClose.Dock = DockStyle.Fill;
   btnFooterRefresh.Margin = new Padding(0, 0, 4, 0);
   btnFooterStopAll.Margin = new Padding(4, 0, 4, 0);
   btnFooterClose.Margin = new Padding(4, 0, 0, 0);
   footerGrid.Controls.Add(btnFooterRefresh, 0, 0);
   footerGrid.Controls.Add(btnFooterStopAll, 1, 0);
   footerGrid.Controls.Add(btnFooterClose, 2, 0);
   footerPanel.Controls.Add(footerGrid);
   Controls.Add(footerPanel);

   body.Dock = DockStyle.Fill;
   body.BackColor = Theme.Bg;
   body.AutoScroll = true;
   body.TabIndex = 0;
   body.HandleCreated += (_, __) => { try { SetWindowTheme(body.Handle, "DarkMode_Explorer", null); } catch { } };
   body.ClientSizeChanged += (_, __) => { if (!layingOut) ReflowCards(); };
   Controls.Add(body);

   BuildDialogChrome();
   headerLabel.BringToFront();
   footerPanel.BringToFront();
   body.BringToFront();

   BuildSections(clientSummary);
   CaptureDialogFonts(this, txtReport);
   LoadFromSettings();
   RefreshStatusAndFastViews();
   LayoutContents();
   ResumeLayout(true);

   if (svc != null) {
    svc.StateUpdated += OnSvcStateUpdated;
    svcHooked = true;
   }
  }

  protected override void OnShown(EventArgs e) {
   base.OnShown(e);
   LayoutContents();
   FitToWorkArea();
   RefreshAll(forceBackgroundProbe: true);
  }

  protected override void OnDpiChanged(DpiChangedEventArgs e) {
   base.OnDpiChanged(e);
   LayoutContents();
   FitToWorkArea();
  }

  string cleanUpstream = "", cleanBypass = "", cleanDnsPool = "", cleanDnsOrder = "", cleanDnsDisabled = "";
  void CaptureCleanDrafts() {
   cleanUpstream = txtUpstream.Box.Text ?? "";
   cleanBypass = txtBypass.Box.Text ?? "";
   cleanDnsPool = txtDnsPool.Box.Text ?? "";
   cleanDnsOrder = txtDnsOrder.Box.Text ?? "";
   cleanDnsDisabled = txtDnsDisabled.Box.Text ?? "";
  }
  bool HasUnsavedDrafts() =>
   !string.Equals(txtUpstream.Box.Text ?? "", cleanUpstream, StringComparison.Ordinal) ||
   !string.Equals(txtBypass.Box.Text ?? "", cleanBypass, StringComparison.Ordinal) ||
   !string.Equals(txtDnsPool.Box.Text ?? "", cleanDnsPool, StringComparison.Ordinal) ||
   !string.Equals(txtDnsOrder.Box.Text ?? "", cleanDnsOrder, StringComparison.Ordinal) ||
   !string.Equals(txtDnsDisabled.Box.Text ?? "", cleanDnsDisabled, StringComparison.Ordinal);

  protected override void OnFormClosing(FormClosingEventArgs e) {
   if (e.CloseReason == CloseReason.UserClosing && Visible && HasUnsavedDrafts()) {
    bool discard;
#if TESTS
    if (ConfirmDiscardForTest != null) discard = ConfirmDiscardForTest();
    else
#endif
    discard = CompactDialog.Confirm(this, Text,
     BetaText("Есть несохранённые изменения. Закрыть без сохранения?", "You have unsaved changes. Close without saving?"),
     BetaText("Отбросить", "Discard"), BetaText("Вернуться", "Stay"), danger: true, defaultNo: true);
    if (!discard) { e.Cancel = true; return; }
   }
   base.OnFormClosing(e);
  }

  protected override void Dispose(bool disposing) {
   if (disposing && !disposedResources) {
    disposedResources = true;
    Interlocked.Increment(ref refreshGen);
    if (svcHooked && svc != null) {
     try { svc.StateUpdated -= OnSvcStateUpdated; } catch { }
     svcHooked = false;
    }
   }
   base.Dispose(disposing);
  }

  void OnSvcStateUpdated() {
   if (disposedResources || IsDisposed || Disposing || !IsHandleCreated) return;
   try {
    BeginInvoke(new Action(() => {
     if (disposedResources || IsDisposed || Disposing) return;
     RefreshStatusAndFastViews();
     ReflowCards();
     RefreshGateSnapshotAsync();
    }));
   } catch { }
  }

  void LayoutContents() {
   float k = Theme.ScaleOf(this);
   int S(int v) => Math.Max(1, (int)Math.Round(v * k));
   ScaleDialogFonts(k);
   txtReport.Font = Theme.CachedMonoFont(8.5f, k);
   Size work = Screen.FromControl(this).WorkingArea.Size;
   int targetW = Math.Min(Math.Max(S(360), work.Width - S(16)), S(460));
   int targetH = Math.Min(Math.Max(S(420), work.Height - S(16)), S(560));
   if (ClientSize.Width != targetW || ClientSize.Height != targetH) {
    ClientSize = new Size(targetW, targetH);
   }
   if (headerLabel != null) {
    int padX = S(14), padTop = S(6), padBot = S(6);
    int wrapW = Math.Max(80, ClientSize.Width - 2 * padX);
    int h = MeasureWrappedHeight(headerLabel.Text, headerLabel.Font, wrapW);
    headerLabel.Padding = new Padding(padX, padTop, padX, padBot);
    headerLabel.Height = Math.Max(S(34), h + padTop + padBot + S(2));
   }
   if (footerPanel != null) {
    footerPanel.Height = S(50);
    footerPanel.Padding = new Padding(S(14), S(8), S(14), S(10));
   }
   if (reportScroll != null) reportScroll.Width = S(10);
   ReflowCards();
  }

  static int MeasureWrappedHeight(string text, Font font, int width) {
   if (string.IsNullOrEmpty(text)) return 0;
   return TextRenderer.MeasureText(text, font, new Size(Math.Max(20, width), int.MaxValue / 4),
    TextFormatFlags.WordBreak | TextFormatFlags.NoPrefix).Height;
  }

  static int MeasureSingleLineHeight(Font font) =>
   TextRenderer.MeasureText("Ag", font, Size.Empty, TextFormatFlags.SingleLine | TextFormatFlags.NoPadding).Height;

  void ReflowCards() {
   if (layingOut || cards.Count == 0) return;
   layingOut = true;
   try {
    // Let AutoScroll derive its range from the frames. A fixed minimum can leave
    // a stale horizontal scrollbar after a section changes the viewport width.
    int width = body.ClientSize.Width;
    LayoutAllCards(body);
    if (width != body.ClientSize.Width) LayoutAllCards(body);
    if (body.HorizontalScroll.Visible || (body.VerticalScroll.Visible && cards[^1].Frame.Bottom - body.AutoScrollPosition.Y <= body.ClientSize.Height)) {
     body.PerformLayout();
     LayoutAllCards(body);
    }
   } finally {
    layingOut = false;
   }
  }

  PillButton MakeBtn(string text, Color fill, Action click) {
   var b = new PillButton { Text = text, Height = 30, Font = Theme.FontSupport(true), AccessibleName = text, TabStop = true, TabIndex = tabSeq++ };
   b.SetFill(fill);
   b.Click += (_, __) => { try { click(); } catch (Exception ex) { CompactDialog.Alert(this, Text, BetaLogScrubber.Scrub(ex.Message), danger: true); } };
   return b;
  }

  readonly Dictionary<CardSection, List<Func<int, int, int, float, Func<int, int>, int>>> secLayouts = new Dictionary<CardSection, List<Func<int, int, int, float, Func<int, int>, int>>>();

  void ClearDeadLists() { cards.Clear(); secLayouts.Clear(); }

  CardSection CreateCard(IconKind icon = IconKind.None, string title = "", string hint = "") {
   var frame = new RoundPanel { Fill = Theme.Card, Border = Theme.Divider, Radius = Theme.SurfaceRadius, TabIndex = cards.Count };
   var sec = new CardSection { Frame = frame, Card = new Panel { BackColor = Theme.Card, TabIndex = 1 } };
   if (icon != IconKind.None) {
    var header = sec.Header = new LinkRow { Icon = icon, Text = title, Subtitle = hint, TabStop = true, TabIndex = 0, AccessibleRole = AccessibleRole.PushButton };
    header.Click += (_, __) => ToggleSection(sec);
    frame.Controls.Add(header);
    sec.Card.Visible = false;
    UpdateHeader(header, false);
   }
   frame.Controls.Add(sec.Card);
   body.Controls.Add(frame);
   cards.Add(sec);
   secLayouts[sec] = new List<Func<int, int, int, float, Func<int, int>, int>>();
   return sec;
  }

  static void UpdateHeader(LinkRow header, bool open) {
   header.Expanded = header.Divider = open;
   header.AccessibleDescription = header.Subtitle + (open ? BetaText(". Свернуть", ". Collapse") : BetaText(". Развернуть", ". Expand"));
   header.Invalidate();
  }

  void ToggleSection(CardSection selected) {
   bool expand = !selected.Header.Expanded;
   body.SuspendLayout();
   try {
    body.AutoScrollPosition = Point.Empty;
    foreach (var sec in cards) {
     if (sec.Header == null) continue;
     bool open = expand && sec == selected;
     UpdateHeader(sec.Header, open);
     sec.Card.Visible = open;
    }
   } finally { body.ResumeLayout(true); }
   ReflowCards();
   if (expand || selected.Frame.Bottom > body.ClientSize.Height)
    body.AutoScrollPosition = new Point(0, Math.Max(0, selected.Frame.Top - body.AutoScrollPosition.Y));
  }

  void PushItem(CardSection sec, Func<int, int, int, float, Func<int, int>, int> fn) => secLayouts[sec].Add(fn);

  void PushToggle(CardSection sec, ToggleRow row, string title, string sub, bool value, Action<bool> onChange, bool divider = true) {
   row.Text = title; row.Subtitle = sub; row.SubtitleColor = Theme.Muted; row.Font = Theme.FontBody();
   row.ShowIconTile = false; row.Divider = divider; row.Checked = value;
   row.AccessibleName = title; row.TabStop = true; row.TabIndex = tabSeq++;
   row.CheckedChanged += (_, __) => {
    if (syncing) return;
    bool next = row.Checked;
    bool prev = !next;
    onChange(next);
    if (SaveAndSync() == SaveSyncResult.SaveFailed) {
     onChange(prev);
     syncing = true;
     try { row.Checked = prev; } finally { syncing = false; }
     string detail = lastSyncError ?? "";
     lastSyncError = (next
      ? BetaText("Не удалось сохранить включение: функция осталась выключенной, служба не запускалась. ",
         "Could not save the change: the feature stays off and no service was started. ")
      : BetaText("Не удалось сохранить отключение: функция осталась включённой, служба продолжает работать. ",
         "Could not save the change: the feature stays on and the service keeps running. ")) + detail;
     lastSyncFailedAfterSave = false;
     RefreshStatusAndFastViews();
     ReflowCards();
    }
   };
   sec.Card.Controls.Add(row);
   PushItem(sec, (x, y, w, k, S) => {
    var sf = Theme.CachedPaintFont(Theme.RowSubPt, k);
    int th = MeasureSingleLineHeight(row.Font);
    int sh = string.IsNullOrEmpty(row.Subtitle) ? 0 : MeasureSingleLineHeight(sf);
    int h = Math.Max(S(42), th + sh + S(10));
    row.Bounds = new Rectangle(x, y, w, h);
    return h;
   });
  }

  void PushField(CardSection sec, string caption, DarkTextField field, string placeholder, int topGap = 6) {
   var lbl = new Label { Text = caption, ForeColor = Theme.Muted, Font = Theme.FontMeta(), UseMnemonic = false, BackColor = Color.Transparent };
   field.Placeholder = placeholder; field.Box.Font = Theme.FontSupport();
   field.TabStop = false; field.Box.TabStop = true;
   field.AccessibleName = caption; field.Box.AccessibleName = caption; field.TabIndex = tabSeq++;
   sec.Card.Controls.Add(lbl);
   sec.Card.Controls.Add(field);
   PushItem(sec, (x, y, w, k, S) => {
    int y0 = y + S(topGap);
    int lh = MeasureWrappedHeight(lbl.Text, lbl.Font, w) + S(2);
    lbl.Bounds = new Rectangle(x, y0, w, lh);
    int fh = S(32);
    field.Bounds = new Rectangle(x, y0 + lh + S(2), w, fh);
    return S(topGap) + lh + S(2) + fh;
   });
  }

  void PushWrappedLabel(CardSection sec, Label lbl, int topGap = 4, bool hideWhenEmpty = true) {
   lbl.UseMnemonic = false; lbl.BackColor = Color.Transparent;
   sec.Card.Controls.Add(lbl);
   PushItem(sec, (x, y, w, k, S) => {
    bool show = !hideWhenEmpty || !string.IsNullOrWhiteSpace(lbl.Text);
    lbl.Visible = show;
    if (!show) return 0;
    int h = MeasureWrappedHeight(lbl.Text, lbl.Font, w) + S(3);
    lbl.Bounds = new Rectangle(x, y + S(topGap), w, h);
    return S(topGap) + h;
   });
  }

  void PushButtonRow(CardSection sec, PillButton[] buttons, float[] weights = null, int topGap = 8, int height = 30) {
   var row = new TableLayoutPanel { ColumnCount = buttons.Length, RowCount = 1, BackColor = Color.Transparent, Margin = Padding.Empty, TabIndex = tabSeq++ };
   row.RowStyles.Add(new RowStyle(SizeType.Percent, 100f));
   for (int i = 0; i < buttons.Length; i++) {
    float wt = weights != null && i < weights.Length ? weights[i] : 100f / buttons.Length;
    row.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, wt));
    var b = buttons[i];
    b.Dock = DockStyle.Fill;
    b.Margin = new Padding(i == 0 ? 0 : 3, 0, i == buttons.Length - 1 ? 0 : 3, 0);
    row.Controls.Add(b, i, 0);
   }
   sec.Card.Controls.Add(row);
   PushItem(sec, (x, y, w, k, S) => {
    int h = S(height);
    for (int i = 0; i < buttons.Length; i++) {
     buttons[i].Margin = new Padding(i == 0 ? 0 : S(3), 0, i == buttons.Length - 1 ? 0 : S(3), 0);
    }
    row.Bounds = new Rectangle(x, y + S(topGap), w, h);
    return S(topGap) + h;
   });
  }

  void BuildSections(string clientSummary) {
   ClearDeadLists();

   // 1. Live Status Card
   var cStatus = CreateCard();
   lblStatusBanner.Font = Theme.FontBody(true); lblStatusBanner.UseMnemonic = false; lblStatusBanner.BackColor = Color.Transparent;
   lblStatusDetail.Font = Theme.FontSecondary(); lblStatusDetail.ForeColor = Theme.Muted; lblStatusDetail.UseMnemonic = false; lblStatusDetail.BackColor = Color.Transparent;
   lblStatusServices.Font = Theme.FontMeta(); lblStatusServices.ForeColor = Theme.TextSub; lblStatusServices.UseMnemonic = false; lblStatusServices.BackColor = Color.Transparent;
   lblStatusBlocker.Font = Theme.FontMeta(); lblStatusBlocker.ForeColor = Theme.Amber; lblStatusBlocker.UseMnemonic = false; lblStatusBlocker.BackColor = Color.Transparent;
   cStatus.Card.Controls.Add(statusDot);
   cStatus.Card.Controls.Add(lblStatusBanner);
   PushItem(cStatus, (x, y, w, k, S) => {
    int dotSz = S(10);
    int tx = x + dotSz + S(8);
    int tw = Math.Max(40, w - dotSz - S(8));
    int bh = Math.Max(S(18), MeasureWrappedHeight(lblStatusBanner.Text, lblStatusBanner.Font, tw) + S(2));
    statusDot.Bounds = new Rectangle(x, y + Math.Max(0, (bh - dotSz) / 2), dotSz, dotSz);
    lblStatusBanner.Bounds = new Rectangle(tx, y, tw, bh);
    return bh;
   });
   PushWrappedLabel(cStatus, lblStatusDetail, topGap: 4);
   PushWrappedLabel(cStatus, lblStatusServices, topGap: 5);
   PushWrappedLabel(cStatus, lblStatusBlocker, topGap: 4);

   // 2. Local Gateway, Routes, Loopback Door, Upstream & Inline Bypass Tester
   var cProxy = CreateCard(IconKind.Server, L.T("Прокси для приложений"), BetaText("Адрес, исключения и маршруты", "Address, exceptions and routes"));
   lblProxyHint.Font = Theme.FontMeta(); lblProxyHint.ForeColor = Theme.Muted;
   lblProxyHint.Text = L.T("Для приложений, которым не хватает обычного DNS. Укажите адрес в настройках приложения.");
   PushWrappedLabel(cProxy, lblProxyHint, topGap: 2, hideWhenEmpty: false);
   lblProxyDirectNote.Font = Theme.FontMeta(); lblProxyDirectNote.ForeColor = Theme.Amber;
   lblProxyDirectNote.Text = L.T("Внешний прокси не задан — трафик идёт напрямую");
   PushWrappedLabel(cProxy, lblProxyDirectNote, topGap: 3);
   PushToggle(cProxy, tgProxy, BetaText("Включить прокси", "Enable proxy"), L.T("Адрес 127.0.0.1:53129"), settings.BetaLocalProxy, v => settings.BetaLocalProxy = v);
   PushToggle(cProxy, tgDoor, BetaText("Перенаправлять порт 443", "Forward port 443"), BetaText($"{LoopbackRangeLabel()} → прокси", $"{LoopbackRangeLabel()} → proxy"), settings.BetaLoopbackDoor, v => settings.BetaLoopbackDoor = v);
   PushToggle(cProxy, tgStrictSys, BetaText("Использовать маршруты Windows", "Use Windows routing"), BetaText("Windows выбирает сетевой адаптер", "Let Windows choose the network adapter"), settings.BetaStrictSystemRouting, v => settings.BetaStrictSystemRouting = v, divider: false);
   PushField(cProxy, BetaText("Внешний прокси (необязательно)", "External proxy (optional)"), txtUpstream, "http://proxy.example:8080");
   PushField(cProxy, BetaText("Какие адреса открывать напрямую", "Addresses to connect to directly"), txtBypass, "192.168.0.0/16, .local, example.com:443");
   btnSaveProxy = MakeBtn(BetaText("Сохранить", "Save"), Theme.Accent, SaveProxyAndBypass);
   btnClearProxy = MakeBtn(BetaText("Убрать внешний прокси", "Clear external proxy"), Theme.Raised, ClearUpstream);
   PushButtonRow(cProxy, new[] { btnSaveProxy, btnClearProxy }, height: 32);
   lblProxyValidation.Font = Theme.FontMeta(); lblProxyValidation.ForeColor = Theme.Muted;
   PushWrappedLabel(cProxy, lblProxyValidation, topGap: 6);

   // Inline bypass checker (reuses BetaBypassMatcher directly)
   var bypassLabel = new Label { Text = BetaText("Проверить адрес по списку исключений", "Test bypass rule (IP or domain[:port])"), ForeColor = Theme.Muted, Font = Theme.FontMeta(), UseMnemonic = false, BackColor = Color.Transparent };
   txtBypassTest.Placeholder = "example.com:443"; txtBypassTest.Box.Font = Theme.FontSupport(); txtBypassTest.AccessibleName = bypassLabel.Text; txtBypassTest.Box.AccessibleName = bypassLabel.Text; txtBypassTest.TabStop = false; txtBypassTest.Box.TabStop = true; txtBypassTest.TabIndex = tabSeq++;
   btnCheckBypass = MakeBtn(BetaText("Проверить", "Test"), Theme.Raised, CheckBypassRule);
   cProxy.Card.Controls.Add(bypassLabel);
   cProxy.Card.Controls.Add(txtBypassTest);
   cProxy.Card.Controls.Add(btnCheckBypass);
   PushItem(cProxy, (x, y, w, k, S) => {
    int y0 = y + S(8);
    int lh = MeasureWrappedHeight(bypassLabel.Text, bypassLabel.Font, w) + S(2);
    bypassLabel.Bounds = new Rectangle(x, y0, w, lh);
    int fh = S(32), btnW = Math.Min(S(112), w / 3);
    txtBypassTest.Bounds = new Rectangle(x, y0 + lh + S(2), Math.Max(40, w - btnW - S(6)), fh);
    btnCheckBypass.Bounds = new Rectangle(txtBypassTest.Right + S(6), y0 + lh + S(2), btnW, fh);
    return S(8) + lh + S(2) + fh;
   });
   lblBypassResult.Font = Theme.FontMeta(); lblBypassResult.ForeColor = Theme.Muted;
   PushWrappedLabel(cProxy, lblBypassResult, topGap: 4);

   // Aligned route table
   var routesCap = new Label { Text = BetaText("МАРШРУТЫ", "ROUTES"), ForeColor = Theme.TextSub, Font = Theme.FontSection(), UseMnemonic = false, BackColor = Color.Transparent };
   lblRoutesEmpty.Font = Theme.FontMeta(); lblRoutesEmpty.ForeColor = Theme.Muted; lblRoutesEmpty.Text = BetaText("Запросов пока нет.", "No requests yet.");
   routesPanel.BackColor = Color.Transparent;
   cProxy.Card.Controls.Add(routesCap);
   cProxy.Card.Controls.Add(routesPanel);
   cProxy.Card.Controls.Add(lblRoutesEmpty);
   PushItem(cProxy, (x, y, w, k, S) => {
    int y0 = y + S(10);
    int ch = MeasureSingleLineHeight(routesCap.Font);
    routesCap.Bounds = new Rectangle(x, y0, w, ch);
    int bodyY = y0 + ch + S(4);
    if (routeRows.Count == 0) {
     routesPanel.Visible = false;
     lblRoutesEmpty.Visible = true;
     int eh = MeasureWrappedHeight(lblRoutesEmpty.Text, lblRoutesEmpty.Font, w) + S(2);
     lblRoutesEmpty.Bounds = new Rectangle(x, bodyY, w, eh);
     return S(10) + ch + S(4) + eh;
    }
    lblRoutesEmpty.Visible = false;
    routesPanel.Visible = true;
    int topH = S(26), ry = 0;
    int cName = (int)(w * 0.23f), cState = (int)(w * 0.22f), cLat = (int)(w * 0.13f);
    int cCnt = Math.Max(40, w - cName - cState - cLat);
    foreach (var rr in routeRows) {
     rr.Name.Font = Theme.CachedPaintFont(8f, k, true);
     rr.State.Font = rr.Latency.Font = rr.Counters.Font = rr.Times.Font = Theme.CachedPaintFont(8f, k);
     bool showTimes = !string.IsNullOrEmpty(rr.Times.Text);
     int timeH = showTimes ? MeasureWrappedHeight(rr.Times.Text, rr.Times.Font, Math.Max(40, w - S(12))) + S(2) : 0;
     int rh = topH + (showTimes ? timeH + S(2) : 0);
     rr.Host.Bounds = new Rectangle(0, ry, w, rh);
     rr.Name.Bounds = new Rectangle(0, 0, cName, topH);
     rr.State.Bounds = new Rectangle(cName, 0, cState, topH);
     rr.Latency.Bounds = new Rectangle(cName + cState, 0, cLat, topH);
     rr.Counters.Bounds = new Rectangle(cName + cState + cLat, 0, cCnt, topH);
     rr.Times.Visible = showTimes;
     if (showTimes) rr.Times.Bounds = new Rectangle(S(6), topH - S(2), Math.Max(40, w - S(12)), timeH);
     ry += rh + S(2);
    }
    routesPanel.Bounds = new Rectangle(x, bodyY, w, Math.Max(1, ry - S(2)));
    return S(10) + ch + S(4) + routesPanel.Height;
   });

   // 3. Local DNS Relay & Custom Pool
   var cDns = CreateCard(IconKind.Globe, L.T("Локальный DNS"), BetaText("Выбор серверов и их порядок", "Choose and prioritize servers"));
   lblDnsHint.Font = Theme.FontMeta(); lblDnsHint.ForeColor = Theme.Muted;
   lblDnsHint.Text = L.T("Отвечает на запросы доменов, не меняя DNS Windows. Укажите адрес в приложении.");
   PushWrappedLabel(cDns, lblDnsHint, topGap: 2, hideWhenEmpty: false);
   PushToggle(cDns, tgDnsRelay, BetaText("Включить локальный DNS", "Enable local DNS"), L.T("Адрес 127.0.0.53:53"), settings.BetaLocalDnsRelay, v => settings.BetaLocalDnsRelay = v);
   PushToggle(cDns, tgDnsRotate, BetaText("Опрашивать несколько серверов", "Query multiple servers"), BetaText("Использовать первый подходящий ответ", "Use the first suitable reply"), settings.BetaDnsRotation, v => settings.BetaDnsRotation = v, divider: false);
   lblDnsPoolSummary.Font = Theme.FontMeta(); lblDnsPoolSummary.ForeColor = Theme.TextSub;
   PushWrappedLabel(cDns, lblDnsPoolSummary, topGap: 4);
   lblDnsBlocker.Font = Theme.FontMeta(); lblDnsBlocker.ForeColor = Theme.Amber;
   PushWrappedLabel(cDns, lblDnsBlocker, topGap: 3);
   PushField(cDns, BetaText("Свои DNS-серверы через запятую", "Custom DNS servers, separated by commas"), txtDnsPool, "1.1.1.1, https://dns.example/dns-query, tls://dns.example:853");
   PushField(cDns, BetaText("Приоритет серверов (коды через запятую)", "Preferred provider IDs/slots (comma-separated)"), txtDnsOrder, "P9, P6");
   PushField(cDns, BetaText("Исключить из списка (коды через запятую)", "Disabled provider IDs/slots (deny-list)"), txtDnsDisabled, "");
   btnSaveDns = MakeBtn(BetaText("Сохранить серверы", "Save servers"), Theme.Accent, SaveDnsPool);
   PushButtonRow(cDns, new[] { btnSaveDns }, height: 32);
   lblDnsValidation.Font = Theme.FontMeta(); lblDnsValidation.ForeColor = Theme.Muted;
   PushWrappedLabel(cDns, lblDnsValidation, topGap: 6);

   // 4. Earlier installs cleanup (extension generation and PAC are deferred/removed in 1.2.5.1)
   var cExt = CreateCard(IconKind.Folder, L.T("Прежние установки"), L.T("Удаление файлов и отвязка"));
   lblExtNote.Font = Theme.FontMeta(); lblExtNote.ForeColor = Theme.Muted;
   lblExtNote.Text = BetaText("Файлы прежней установки и привязка браузера. Новое расширение и PAC в 1.2.5.1 отключены.", "Earlier installation files and browser binding. New extension and PAC are disabled in 1.2.5.1.");
   PushWrappedLabel(cExt, lblExtNote, topGap: 2, hideWhenEmpty: false);
   btnRemoveExt = MakeBtn(BetaText("Удалить файлы", "Remove files"), Theme.Raised, RemoveExtensionFilesUi);
   btnUnregNm = MakeBtn(BetaText("Отвязать расширение", "Unlink extension"), Theme.Raised, UnregisterNativeHostUi);
   PushButtonRow(cExt, new[] { btnRemoveExt, btnUnregNm }, new[] { 46f, 54f }, height: 32);
   btnOpenExt = MakeBtn(BetaText("Открыть папку", "Open folder"), Theme.Raised, OpenExtensionDirUi);
   btnGuide = MakeBtn(BetaText("Инструкция", "Setup guide"), Theme.Raised, SaveSetupGuideUi);
   PushButtonRow(cExt, new[] { btnOpenExt, btnGuide }, new[] { 50f, 50f }, topGap: 6, height: 32);
   lblExtStatus.Font = Theme.FontMeta(); lblExtStatus.ForeColor = Theme.Muted;
   PushWrappedLabel(cExt, lblExtStatus, topGap: 6);

   // 5. Log Diagnostics, Build Watcher, Manual Installs & Hygiene
   var cDiag = CreateCard(IconKind.Pulse, BetaText("Диагностика приложений", "App diagnostics"), BetaText("Журналы, версии и проверка сети", "Logs, versions and network check"));
   PushToggle(cDiag, tgLogs, L.T("Искать ошибки в журналах"), BetaText("Файлы приложений останутся без изменений", "App files stay unchanged"), settings.BetaClientLogDiagnostics, v => settings.BetaClientLogDiagnostics = v);
   PushToggle(cDiag, tgWatcher, L.T("Обновления приложений"), BetaText("Патч нужно применить вручную", "Patches are applied manually"), settings.BetaBuildWatcher, v => settings.BetaBuildWatcher = v);
   PushToggle(cDiag, tgCompactLog, BetaText("Короткий журнал AGDNS", "Compact AGDNS log"), BetaText("Без повторов в течение 30 секунд, до 64 КБ", "Skip repeats for 30 seconds, up to 64 KB"), settings.BetaKeepLogsCompact, v => settings.BetaKeepLogsCompact = v, divider: false);
   PushField(cDiag, BetaText("Добавить папку установки вручную", "Add installation folder manually"), txtManualPath, @"C:\Apps\Antigravity");
   btnAddInstall = MakeBtn(BetaText("Добавить", "Add"), Theme.Raised, AddManualInstall);
   btnBrowseInstall = MakeBtn(BetaText("Обзор…", "Browse…"), Theme.Raised, BrowseManualInstall);
   btnClearInstalls = MakeBtn(BetaText("Сбросить пути", "Clear paths"), Theme.Raised, ClearManualInstalls);
   PushButtonRow(cDiag, new[] { btnAddInstall, btnBrowseInstall, btnClearInstalls }, new[] { 34f, 32f, 34f }, height: 32);
   lblManualValidation.Font = Theme.FontMeta(); lblManualValidation.ForeColor = Theme.Muted;
   PushWrappedLabel(cDiag, lblManualValidation, topGap: 4);

   manualListPanel.BackColor = Color.Transparent;
   manualListPanel.TabIndex = tabSeq++;
   cDiag.Card.Controls.Add(manualListPanel);
   PushItem(cDiag, (x, y, w, k, S) => {
    if (manualRows.Count == 0) { manualListPanel.Visible = false; return 0; }
    manualListPanel.Visible = true;
    int rh = S(26), rmW = S(26), ry = S(4);
    foreach (var mr in manualRows) {
     mr.PathLabel.Font = Theme.CachedPaintFont(8f, k);
     mr.RemoveBtn.Font = Theme.CachedPaintFont(8.5f, k, true);
     mr.Host.Bounds = new Rectangle(0, ry, w, rh);
     mr.PathLabel.Bounds = new Rectangle(0, 0, Math.Max(40, w - rmW - S(4)), rh);
     mr.RemoveBtn.Bounds = new Rectangle(Math.Max(40, w - rmW), 0, rmW, rh);
     ry += rh + S(2);
    }
    manualListPanel.Bounds = new Rectangle(x, y + S(4), w, Math.Max(1, ry));
    return S(4) + manualListPanel.Height;
   });

   lblStatusCode.Font = Theme.FontMeta(); lblStatusCode.ForeColor = Theme.Amber;
   PushWrappedLabel(cDiag, lblStatusCode, topGap: 8);
   diagSummaryFrame = new RoundPanel { Fill = Theme.Field, Border = Theme.Divider, Radius = Theme.RadiusMd, TabIndex = tabSeq++ };
   lblHygiene.Font = Theme.FontMeta(); lblHygiene.ForeColor = Theme.Muted; lblHygiene.UseMnemonic = false; lblHygiene.BackColor = Color.Transparent;
   lblTargets.Font = Theme.FontMeta(); lblTargets.ForeColor = Theme.Text; lblTargets.UseMnemonic = false; lblTargets.BackColor = Color.Transparent;
   Label lblClientSummary = string.IsNullOrWhiteSpace(clientSummary) ? null : new Label { Text = clientSummary, Font = Theme.FontMeta(), ForeColor = Theme.TextSub, UseMnemonic = false, BackColor = Color.Transparent };
   diagSummaryFrame.Controls.Add(lblHygiene);
   diagSummaryFrame.Controls.Add(lblTargets);
   if (lblClientSummary != null) diagSummaryFrame.Controls.Add(lblClientSummary);
   cDiag.Card.Controls.Add(diagSummaryFrame);
   PushItem(cDiag, (x, y, w, k, S) => {
    int padX = S(10), padY = S(8), innerW = Math.Max(40, w - 2 * padX), dy = padY;
    void Place(Label lbl, int gap) {
     bool show = lbl != null && !string.IsNullOrWhiteSpace(lbl.Text);
     if (lbl != null) lbl.Visible = show;
     if (!show) return;
     if (dy > padY) dy += S(gap);
     int h = MeasureWrappedHeight(lbl.Text, lbl.Font, innerW) + S(2);
     lbl.Bounds = new Rectangle(padX, dy, innerW, h);
     dy += h;
    }
    Place(lblHygiene, 0);
    Place(lblTargets, 6);
    Place(lblClientSummary, 5);
    if (dy == padY) { diagSummaryFrame.Visible = false; return 0; }
    diagSummaryFrame.Visible = true;
    int fh = dy + padY;
    diagSummaryFrame.Bounds = new Rectangle(x, y + S(8), w, fh);
    return S(8) + fh;
   });
   btnCheckEgress = MakeBtn(BetaText("Проверить подключение", "Check egress (VPN / interface)"), Theme.Raised, () => _ = CheckEgressAsync());
   PushButtonRow(cDiag, new[] { btnCheckEgress }, topGap: 8, height: 32);
   lblEgressResult.Font = Theme.FontMeta(); lblEgressResult.ForeColor = Theme.TextSub;
   PushWrappedLabel(cDiag, lblEgressResult, topGap: 4);

   // 6. Redacted Diagnostic Report
   var cRep = CreateCard(IconKind.Copy, BetaText("Отчёт для поддержки", "Support report"), BetaText("Проверить, скопировать или сохранить", "Review, copy or save"));
   reportFrame = new RoundPanel { Fill = Theme.Field, Border = Theme.Divider, Radius = Theme.RadiusMd, TabIndex = tabSeq++ };
   txtReport.Dock = DockStyle.None; txtReport.Multiline = true; txtReport.ReadOnly = true;
   txtReport.ScrollBars = ScrollBars.None; txtReport.BackColor = Theme.Field; txtReport.ForeColor = Theme.LogText;
   txtReport.BorderStyle = BorderStyle.None; txtReport.WordWrap = true; txtReport.Font = Theme.FontMono(8.5f);
   txtReport.TabIndex = tabSeq++;
   txtReport.AccessibleName = BetaText("Очищенный диагностический отчёт", "Redacted diagnostic report");
   reportScroll = DarkVScrollBar.Attach(txtReport);
   reportScroll.Dock = DockStyle.None;
   reportScroll.VisibleChanged += (_, __) => LayoutReportInner();
   txtReport.HandleCreated += (_, __) => { Theme.AttachDarkEditMenu(txtReport, true); reportScroll?.SyncFromTarget(); };
   txtReport.Resize += (_, __) => reportScroll?.SyncFromTarget();
   reportFrame.Controls.Add(txtReport);
   reportFrame.Controls.Add(reportScroll);
   cRep.Card.Controls.Add(reportFrame);
   PushItem(cRep, (x, y, w, k, S) => {
    int h = S(162);
    reportFrame.Bounds = new Rectangle(x, y, w, h);
    LayoutReportInner();
    return h;
   });
   btnCopyRep = MakeBtn(BetaText("Копировать отчёт", "Copy report"), Theme.Accent, CopyReportUi);
   btnSaveRep = MakeBtn(BetaText("Сохранить…", "Save…"), Theme.Raised, SaveReportUi);
   btnCopyRep.Enabled = false;
   btnSaveRep.Enabled = false;
   PushButtonRow(cRep, new[] { btnCopyRep, btnSaveRep }, height: 32);
   lblReportStatus.Font = Theme.FontMeta(); lblReportStatus.ForeColor = Theme.Muted;
   lblReportStatus.Text = BetaText("Отчёт ещё не собран.", "Report is not built yet.");
   PushWrappedLabel(cRep, lblReportStatus, topGap: 4);
  }

  void LayoutReportInner() {
   if (reportFrame == null || txtReport.IsDisposed) return;
   float k = Theme.ScaleOf(this);
   int S(int v) => Math.Max(1, (int)Math.Round(v * k));
   int padX = S(10), padY = S(8);
   int sbW = reportScroll != null && reportScroll.Visible ? S(10) : 0;
   int sbGap = reportScroll != null && reportScroll.Visible ? S(4) : 0;
   txtReport.Bounds = new Rectangle(padX, padY, Math.Max(1, reportFrame.Width - 2 * padX - sbW - sbGap), Math.Max(1, reportFrame.Height - 2 * padY));
   if (reportScroll != null) reportScroll.Bounds = new Rectangle(Math.Max(1, reportFrame.Width - padX - sbW), padY, Math.Max(1, sbW), Math.Max(1, reportFrame.Height - 2 * padY));
  }

  void RebuildRouteRows(BetaRouteRow[] routes) {
   int count = routes?.Length ?? 0;
   if (count == 0 && routeRows.Count == 0) return;
   bool structuralChange = count != routeRows.Count;
   if (structuralChange) routesPanel.SuspendLayout();
   try {
    while (routeRows.Count > count) {
     int last = routeRows.Count - 1;
     var rr = routeRows[last];
     routeRows.RemoveAt(last);
     routesPanel.Controls.Remove(rr.Host);
     rr.Host.Dispose();
    }
    while (routeRows.Count < count) {
     var host = new Panel { BackColor = Theme.Field };
     var lName = new Label { Font = Theme.FontMeta(true), TextAlign = ContentAlignment.MiddleLeft, Padding = new Padding(6, 0, 0, 0), UseMnemonic = false };
     var lState = new Label { Font = Theme.FontMeta(), TextAlign = ContentAlignment.MiddleLeft, UseMnemonic = false };
     var lLat = new Label { ForeColor = Theme.TextSub, Font = Theme.FontMeta(), TextAlign = ContentAlignment.MiddleRight, UseMnemonic = false };
     var lCnt = new Label { ForeColor = Theme.Muted, Font = Theme.FontMeta(), TextAlign = ContentAlignment.MiddleRight, Padding = new Padding(0, 0, 6, 0), UseMnemonic = false };
     var lTimes = new Label { ForeColor = Theme.MutedDim, Font = Theme.FontMeta(), TextAlign = ContentAlignment.MiddleLeft, UseMnemonic = false, Visible = false };
     host.Controls.AddRange(new Control[] { lName, lState, lLat, lCnt, lTimes });
     routesPanel.Controls.Add(host);
     routeRows.Add(new RouteRowUi { Host = host, Name = lName, State = lState, Latency = lLat, Counters = lCnt, Times = lTimes });
    }
    static void SetLabel(Label lbl, string text, Color color) {
     if (!string.Equals(lbl.Text, text, StringComparison.Ordinal)) lbl.Text = text;
     if (lbl.ForeColor != color) lbl.ForeColor = color;
    }
    for (int i = 0; i < count; i++) {
     var r = routes[i];
     var rr = routeRows[i];
     string name = r.Kind switch {
      BetaRouteKind.Own => BetaText("Свой прокси", "Own proxy"),
      BetaRouteKind.Direct => BetaText("Прямой", "Direct"),
      _ => BetaText("Резервный", "Fallback")
     };
     (string stateTxt, Color stateColor) = !r.Usable
      ? (BetaText("Не задан", "Not set"), Theme.MutedDim)
      : r.Tier switch {
       0 => (BetaText("Проверен", "Proven"), Theme.Green),
       1 => (BetaText("Измерен", "Measured"), Theme.StatusInfo),
       3 => (BetaText($"Пауза {r.BenchRemainingMinutes} м", $"Paused {r.BenchRemainingMinutes}m"), Theme.Amber),
       _ => (BetaText("Ожидание", "Waiting"), Theme.Muted)
      };
     string lat = r.LatencyMs.HasValue ? $"{r.LatencyMs.Value:0} " + BetaText("мс", "ms") : "—";
     string cnt = BetaText($"ок {r.AnswerCount} · отказ {r.RefusalCount} · открыто {r.OpenTunnels}", $"ok {r.AnswerCount} · ref {r.RefusalCount} · open {r.OpenTunnels}");
     bool showTimes = r.LastOkUtc.HasValue || r.LastRefusalUtc.HasValue || r.AnswerCount > 0 || r.RefusalCount > 0;
     string okT = r.LastOkUtc.HasValue ? r.LastOkUtc.Value.ToLocalTime().ToString("HH:mm:ss", CultureInfo.InvariantCulture) : "—";
     string refT = r.LastRefusalUtc.HasValue ? r.LastRefusalUtc.Value.ToLocalTime().ToString("HH:mm:ss", CultureInfo.InvariantCulture) : "—";
     string times = showTimes
      ? BetaText($"Посл. ок {okT} · посл. отказ {refT}", $"Last ok {okT} · last ref {refT}")
      : "";
     SetLabel(rr.Name, name, r.Usable ? Theme.Text : Theme.MutedDim);
     SetLabel(rr.State, stateTxt, stateColor);
     SetLabel(rr.Latency, lat, Theme.TextSub);
     SetLabel(rr.Counters, cnt, Theme.Muted);
     SetLabel(rr.Times, times, r.LastRefusalUtc.HasValue && (!r.LastOkUtc.HasValue || r.LastRefusalUtc.Value > r.LastOkUtc.Value) ? Theme.Amber : Theme.MutedDim);
    }
   } finally {
    if (structuralChange) routesPanel.ResumeLayout(true);
   }
  }

  void RebuildManualRowsIfNeeded() {
   var list = settings.BetaManualInstalls ?? new List<string>();
   string key = string.Join("\n", list);
   if (string.Equals(key, manualPathsKey, StringComparison.Ordinal)) return;
   manualPathsKey = key;
   manualListPanel.SuspendLayout();
   try {
    foreach (var mr in manualRows) {
     manualListPanel.Controls.Remove(mr.Host);
     mr.Host.Dispose();
    }
    manualRows.Clear();
    int rmIdx = 0;
    foreach (string path in list.ToArray()) {
     string captured = path;
     string scrubbed = BetaLogScrubber.Scrub(path);
     var host = new Panel { BackColor = Theme.Field, TabIndex = rmIdx };
     var lbl = new Label { Text = scrubbed, ForeColor = Theme.TextSub, Font = Theme.FontMeta(), TextAlign = ContentAlignment.MiddleLeft, AutoEllipsis = true, Padding = new Padding(6, 0, 2, 0), UseMnemonic = false };
     var rm = new PillButton { Text = "×", Font = Theme.FontSupport(true), TabStop = true, TabIndex = 0, AccessibleName = BetaText("Удалить путь: ", "Remove path: ") + scrubbed };
     rm.SetFill(Theme.Raised);
     rm.Click += (_, __) => {
      var prev = settings.BetaManualInstalls.ToList();
      settings.BetaManualInstalls.RemoveAll(p => string.Equals(p, captured, StringComparison.OrdinalIgnoreCase));
      if (SaveAndSync() == SaveSyncResult.SaveFailed) {
       settings.BetaManualInstalls.Clear();
       settings.BetaManualInstalls.AddRange(prev);
       lblManualValidation.ForeColor = Theme.Red;
       lblManualValidation.Text = BetaText("Не удалось удалить путь — список восстановлен.", "Could not remove path — list restored.");
       RefreshStatusAndFastViews();
       ReflowCards();
       EnsureErrorFieldVisible(lblManualValidation, txtManualPath.Box, lblManualValidation);
      }
     };
     host.Controls.Add(lbl);
     host.Controls.Add(rm);
     manualListPanel.Controls.Add(host);
     manualRows.Add(new ManualPathRowUi { Host = host, PathLabel = lbl, RemoveBtn = rm });
     rmIdx++;
    }
   } finally {
    manualListPanel.ResumeLayout(true);
   }
  }

  protected override void OnLayout(LayoutEventArgs levent) {
   base.OnLayout(levent);
   if (!layingOut && cards.Count > 0 && body.ClientSize.Width > 0) ReflowCards();
  }

  void LoadFromSettings() {
   syncing = true;
   try {
    tgLogs.Checked = settings.BetaClientLogDiagnostics;
    tgProxy.Checked = settings.BetaLocalProxy;
    tgDoor.Checked = settings.BetaLoopbackDoor;
    tgDnsRelay.Checked = settings.BetaLocalDnsRelay;
    tgDnsRotate.Checked = settings.BetaDnsRotation;
    tgStrictSys.Checked = settings.BetaStrictSystemRouting;
    tgWatcher.Checked = settings.BetaBuildWatcher;
    tgCompactLog.Checked = settings.BetaKeepLogsCompact;
    bool upstreamDecryptFailed = false;
    cachedHasUpstream = false;
    lastLoadedMaskedUpstream = "";
    if (!string.IsNullOrWhiteSpace(settings.BetaUpstreamProxyProtected)) {
     string unprot = BetaUpstreamProxy.Unprotect(settings.BetaUpstreamProxyProtected);
     if (BetaUpstreamProxy.TryParse(unprot, out var up, out _)) {
      cachedHasUpstream = true;
      lastLoadedMaskedUpstream = up.DisplayMasked();
      txtUpstream.Box.Text = lastLoadedMaskedUpstream;
     } else {
      upstreamDecryptFailed = true;
      txtUpstream.Box.Text = "";
     }
    } else {
     txtUpstream.Box.Text = "";
    }
    txtBypass.Box.Text = settings.BetaDirectBypassRules ?? "";
    txtDnsPool.Box.Text = settings.BetaCustomDnsPool ?? "";
    txtDnsOrder.Box.Text = settings.BetaDnsProviderOrder ?? "";
    txtDnsDisabled.Box.Text = settings.BetaDisabledDnsProviders ?? "";
    storedUpstreamUnreadable = upstreamDecryptFailed;
    if (upstreamDecryptFailed) {
     lblProxyValidation.ForeColor = Theme.Amber;
     lblProxyValidation.Text = BetaText(
      "Не удалось прочитать адрес прокси. Введите его заново или удалите.",
      "Could not read the saved proxy. Enter it again or clear it.");
    }
    CaptureCleanDrafts();
   } finally { syncing = false; }
  }

  SaveSyncResult SaveAndSync() {
   lastSyncError = null;
   lastSyncFailedAfterSave = false;
   bool saved;
   try {
    saved = settings.Save();
   } catch (Exception ex) {
    lastSyncError = BetaText("Ошибка сохранения настроек: ", "Failed to save settings: ") + BetaLogScrubber.Scrub(ex.Message);
    RefreshStatusAndFastViews();
    ReflowCards();
    return SaveSyncResult.SaveFailed;
   }
   if (!saved) {
    lastSyncError = BetaText("Не удалось сохранить настройки: ", "Failed to save settings: ") + BetaLogScrubber.Scrub(settings.LastSaveError ?? "");
    RefreshStatusAndFastViews();
    ReflowCards();
    return SaveSyncResult.SaveFailed;
   }
   stoppedUnsavedNotice = false;
   Changed = true;
   bool syncFailed = false;
   try {
#if TESTS
    if (SyncOverrideForTest != null) SyncOverrideForTest(settings);
    else
#endif
    svc?.Sync(settings);
   } catch (Exception ex) {
    // F19: saved-but-not-synced is a distinct outcome; callers must not treat it as success.
    syncFailed = true;
    lastSyncFailedAfterSave = true;
    lastSyncError = BetaText("Ошибка синхронизации служб: ", "Service sync failed: ") + BetaLogScrubber.Scrub(ex.Message);
   }
   onSettingsChanged?.Invoke();
#if TESTS
   if (SuppressBackgroundProbeForTest) { RefreshStatusAndFastViews(); ReflowCards(); }
   else
#endif
   RefreshAll(forceBackgroundProbe: true);
   return syncFailed ? SaveSyncResult.SavedSyncFailed : SaveSyncResult.SavedAndSynced;
  }

  void StopAllBetaServices() {
   bool prevProxy = settings.BetaLocalProxy;
   bool prevDns = settings.BetaLocalDnsRelay;
   bool prevDoor = settings.BetaLoopbackDoor;
   syncing = true;
   try {
    settings.BetaLocalProxy = false;
    settings.BetaLocalDnsRelay = false;
    settings.BetaLoopbackDoor = false;
    tgProxy.Checked = false;
    tgDnsRelay.Checked = false;
    tgDoor.Checked = false;
   } finally { syncing = false; }
   // F19: Stop must stop the running services even when saving the flags fails; the saved
   // settings (and therefore the next start) are then reported honestly instead of implied.
   var res = SaveAndSync();
   if (res == SaveSyncResult.SaveFailed) {
    syncing = true;
    try {
     settings.BetaLocalProxy = prevProxy;
     settings.BetaLocalDnsRelay = prevDns;
     settings.BetaLoopbackDoor = prevDoor;
     tgProxy.Checked = prevProxy;
     tgDnsRelay.Checked = prevDns;
     tgDoor.Checked = prevDoor;
    } finally { syncing = false; }
    try { svc?.StopAll(); } catch { }
    stoppedUnsavedNotice = true;
    RefreshStatusAndFastViews();
    ReflowCards();
   } else if (res == SaveSyncResult.SavedSyncFailed) {
    try { svc?.StopAll(); } catch { }
    RefreshStatusAndFastViews();
    ReflowCards();
   }
  }

  void SaveProxyAndBypass() {
   var notes = new List<string>();
   string prevProt = settings.BetaUpstreamProxyProtected;
   string nextProtected = prevProt;
   string maskedDisplay = lastLoadedMaskedUpstream;
   string rawUp = txtUpstream.Box.Text.Trim();
   bool nextHasUpstream = cachedHasUpstream;
   bool preserveOnly = false;
   if (rawUp.Length == 0) {
    if (!string.IsNullOrEmpty(prevProt)) {
     // H01: an empty box does not mean clear when a saved secret exists (for example an
     // unreadable DPAPI blob). Only the explicit "Clear" action removes stored credentials.
     preserveOnly = true;
     notes.Add(BetaText("Сохранённый прокси не изменён", "Saved proxy unchanged"));
    } else {
     nextProtected = "";
     maskedDisplay = "";
     nextHasUpstream = false;
    }
   } else if (string.Equals(rawUp, lastLoadedMaskedUpstream, StringComparison.Ordinal) && !string.IsNullOrEmpty(lastLoadedMaskedUpstream)) {
    preserveOnly = true;
    notes.Add(BetaText("Адрес прокси не изменился", "Proxy unchanged"));
   } else if (rawUp.Contains("***:***@", StringComparison.Ordinal)) {
    lblProxyValidation.ForeColor = Theme.Amber;
    lblProxyValidation.Text = BetaText(
     "Прокси: чтобы изменить адрес с паролем, введите логин и пароль полностью.",
     "Proxy: to change a password-protected address, enter the full username and password.");
    ReflowCards();
    EnsureErrorFieldVisible(txtUpstream, txtUpstream.Box, lblProxyValidation);
    return;
   } else {
    if (!BetaUpstreamProxy.TryParse(rawUp, out var up, out string err)) {
     lblProxyValidation.ForeColor = Theme.Red;
     lblProxyValidation.Text = ProxyInputErrorText(err);
     ReflowCards();
     EnsureErrorFieldVisible(txtUpstream, txtUpstream.Box, lblProxyValidation);
     return;
    }
    string protectedVal = null;
    try {
     protectedVal = protectUpstream(rawUp);
    } catch { protectedVal = null; }
    if (string.IsNullOrEmpty(protectedVal)) {
     lblProxyValidation.ForeColor = Theme.Red;
     lblProxyValidation.Text = BetaText("Прокси: не удалось защитить пароль. Настройки не изменены — проверьте ввод и повторите.", "Proxy: could not protect the password. Settings unchanged — check the input and try again.");
     ReflowCards();
     EnsureErrorFieldVisible(txtUpstream, txtUpstream.Box, lblProxyValidation);
     return;
    }
    nextProtected = protectedVal;
    maskedDisplay = up.DisplayMasked();
    nextHasUpstream = true;
    notes.Add(BetaText("Прокси: ", "Proxy: ") + maskedDisplay);
   }
   string rawBy = txtBypass.Box.Text.Trim();
   BetaBypassMatcher.Parse(rawBy, out var errs);
   if (errs.Length > 0) {
    lblProxyValidation.ForeColor = Theme.Red;
    lblProxyValidation.Text = BypassErrorsText(errs);
    ReflowCards();
    EnsureErrorFieldVisible(txtBypass, txtBypass.Box, lblProxyValidation);
    return;
   }
   string prevBy = settings.BetaDirectBypassRules;
   settings.BetaUpstreamProxyProtected = nextProtected;
   settings.BetaDirectBypassRules = rawBy;
   var saveRes = SaveAndSync();
   if (saveRes == SaveSyncResult.SaveFailed) {
    settings.BetaUpstreamProxyProtected = prevProt;
    settings.BetaDirectBypassRules = prevBy;
    lblProxyValidation.ForeColor = Theme.Red;
    lblProxyValidation.Text = BetaText("Не удалось сохранить настройки шлюза.", "Failed to save gateway settings.");
    ReflowCards();
    EnsureErrorFieldVisible(lblProxyValidation, btnSaveProxy, txtUpstream, lblProxyValidation);
    return;
   }
   bool secretReplaced = !string.Equals(nextProtected, prevProt, StringComparison.Ordinal);
   if (secretReplaced) storedUpstreamUnreadable = false;
   cachedHasUpstream = nextHasUpstream;
   lastLoadedMaskedUpstream = maskedDisplay;
   if (!preserveOnly || !storedUpstreamUnreadable) txtUpstream.Box.Text = maskedDisplay;
   cleanUpstream = txtUpstream.Box.Text ?? "";
   cleanBypass = txtBypass.Box.Text ?? "";
   notes.Add(BetaText("исключения сохранены", "bypass OK"));
   bool unreadableWarn = storedUpstreamUnreadable && !secretReplaced;
   if (preserveOnly && string.IsNullOrEmpty(prevProt)) {
    // no stored secret and no new input: nothing to preserve, only bypass was edited
   } else if (unreadableWarn) {
    notes.Add(BetaText("сохранённый прокси по-прежнему не прочитан — введите новый адрес или нажмите «Убрать»",
     "saved proxy is still unreadable — enter a new address or use Clear"));
   } else if (preserveOnly && !string.IsNullOrEmpty(prevProt)) {
    notes.Add(BetaText("для удаления нажмите «Убрать внешний прокси»", "use Clear external proxy to remove it"));
   }
   if (saveRes == SaveSyncResult.SavedSyncFailed) {
    lblProxyValidation.ForeColor = Theme.Amber;
    lblProxyValidation.Text = string.Join(" · ", notes) + " · " + BetaText("сохранено, но служба не обновилась", "saved, service sync failed");
    RefreshStatusAndFastViews();
    ReflowCards();
    return;
   }
   bool bindWarn = settings.BetaLocalProxy && svc != null && (!svc.ProxyRunning || svc.CurrentBlockers.Any(b => b.Slot == "proxy"));
   lblProxyValidation.ForeColor = (bindWarn || unreadableWarn || preserveOnly) ? Theme.Amber : Theme.Green;
   lblProxyValidation.Text = string.Join(" · ", notes) + (bindWarn ? " · " + BetaText("порт занят/не запущен", "port busy/stopped") : "");
   RefreshStatusAndFastViews();
   ReflowCards();
  }

  void ClearUpstream() {
   // F19: revert in-memory settings only on SaveFailed; keep saved clear on SavedSyncFailed.
   string prevProtected = settings.BetaUpstreamProxyProtected;
   string prevMasked = lastLoadedMaskedUpstream;
   string prevText = txtUpstream.Box.Text;
   bool prevHasUpstream = cachedHasUpstream;
   bool prevUnreadable = storedUpstreamUnreadable;
   settings.BetaUpstreamProxyProtected = "";
   lastLoadedMaskedUpstream = "";
   cachedHasUpstream = false;
   storedUpstreamUnreadable = false;
   txtUpstream.Box.Text = "";
   var saveRes = SaveAndSync();
   if (saveRes == SaveSyncResult.SaveFailed) {
    settings.BetaUpstreamProxyProtected = prevProtected;
    lastLoadedMaskedUpstream = prevMasked;
    cachedHasUpstream = prevHasUpstream;
    storedUpstreamUnreadable = prevUnreadable;
    txtUpstream.Box.Text = prevText;
    lblProxyValidation.ForeColor = Theme.Red;
    lblProxyValidation.Text = BetaText("Не удалось удалить адрес прокси — настройки не изменены.", "Could not clear the proxy — settings unchanged.");
    RefreshStatusAndFastViews();
    ReflowCards();
    EnsureErrorFieldVisible(lblProxyValidation, btnClearProxy, lblProxyValidation);
    return;
   } else if (saveRes == SaveSyncResult.SavedSyncFailed) {
    lblProxyValidation.ForeColor = Theme.Amber;
    lblProxyValidation.Text = BetaText("Адрес прокси удалён, но служба не обновилась.", "Proxy cleared, but service sync failed.");
   } else {
    cleanUpstream = txtUpstream.Box.Text ?? "";
    lblProxyValidation.ForeColor = Theme.Muted;
    lblProxyValidation.Text = BetaText("Адрес прокси удалён.", "Proxy cleared.");
   }
   RefreshStatusAndFastViews();
   ReflowCards();
  }

  void CheckBypassRule() {
   string target = txtBypassTest.Box.Text.Trim();
   if (target.Length == 0) {
    lblBypassResult.ForeColor = Theme.Muted;
    lblBypassResult.Text = BetaText("Введите IP или домен[:порт].", "Enter an IP or domain[:port].");
    ReflowCards();
    return;
   }
   if (!BetaBypassMatcher.TryParseHostPort(target, out string host, out int port, out string parseErr)) {
    lblBypassResult.ForeColor = Theme.Amber;
    lblBypassResult.Text = BypassTargetErrorText(parseErr);
    ReflowCards();
    EnsureErrorFieldVisible(txtBypassTest, txtBypassTest.Box, lblBypassResult);
    return;
   }
   var matcher = BetaBypassMatcher.Parse(txtBypass.Box.Text, out var errs);
   if (errs.Length > 0) {
    lblBypassResult.ForeColor = Theme.Amber;
    lblBypassResult.Text = BypassErrorsText(errs);
    ReflowCards();
    EnsureErrorFieldVisible(txtBypass, txtBypass.Box, lblBypassResult);
    return;
   }
   bool matched = matcher.Matches(host, port);
   string targetLabel = host.Contains(':') ? $"[{host}]:{port}" : $"{host}:{port}";
   lblBypassResult.ForeColor = matched ? Theme.Green : Theme.StatusInfo;
   lblBypassResult.Text = matched
    ? BetaText($"{targetLabel} → напрямую (исключение или локальная сеть)", $"{targetLabel} → direct (bypass or private LAN)")
    : BetaText($"{targetLabel} → через шлюз AGDNS", $"{targetLabel} → via AGDNS gateway");
   ReflowCards();
  }

  void SaveDnsPool() {
   string rawPool = txtDnsPool.Box.Text.Trim();
   string rawOrder = txtDnsOrder.Box.Text.Trim();
   string rawDisabled = txtDnsDisabled.Box.Text.Trim();
   var custom = BetaResolverPool.ParseCustomEntries(rawPool, out var errs);
   if (errs.Length > 0) {
    lblDnsValidation.ForeColor = Theme.Red;
    lblDnsValidation.Text = DnsPoolErrorsText(errs);
    ReflowCards();
    EnsureErrorFieldVisible(txtDnsPool, txtDnsPool.Box, lblDnsValidation);
    return;
   }
   if (custom.Any(e => e.Kind == BetaResolverKind.Udp)) {
    string udpWarning = BetaText(
     "Пользовательский UDP-сервер передаёт DNS-запросы открытым текстом, без шифрования. Продолжить сохранение?",
     "A custom UDP server sends DNS queries in plaintext, without encryption. Continue saving?");
    lblDnsValidation.ForeColor = Theme.Amber;
    lblDnsValidation.Text = udpWarning;
    ReflowCards();
    bool confirmed;
#if TESTS
    if (UdpWarningConfirmForTest != null) confirmed = UdpWarningConfirmForTest();
    else
#endif
    confirmed = CompactDialog.Confirm(this, Text, udpWarning, BetaText("Сохранить", "Save"), BetaText("Отмена", "Cancel"), danger: false, defaultNo: true);
    if (!confirmed) {
     lblDnsValidation.ForeColor = Theme.Amber;
     lblDnsValidation.Text = BetaText(
      "Не сохранено: пользовательский UDP передаёт DNS-запросы открытым текстом, без шифрования.",
      "Not saved: custom UDP sends DNS queries in plaintext, without encryption.");
     ReflowCards();
     EnsureErrorFieldVisible(txtDnsPool, txtDnsPool.Box, lblDnsValidation);
     return;
    }
   }
   // Check unknown ID/slot tokens so typos in order or deny-list are surfaced immediately.
   var previewAll = BuildAllPoolCandidates(rawPool);
   var unkOrder = BetaResolverPool.FindUnknownProviderTokens(previewAll, rawOrder);
   var unkDis = BetaResolverPool.FindUnknownProviderTokens(previewAll, rawDisabled);
   // F18 (G09): a typo in the deny-list/order must not overwrite the effective list.
   var preUnknowns = unkOrder.Concat(unkDis).Distinct(StringComparer.OrdinalIgnoreCase).ToArray();
   if (preUnknowns.Length > 0) {
    lblDnsValidation.ForeColor = Theme.Red;
    lblDnsValidation.Text = DnsUnknownCodesText(unkOrder.Length > 0, unkDis.Length > 0);
    ReflowCards();
    EnsureErrorFieldVisible(unkOrder.Length > 0 ? txtDnsOrder : txtDnsDisabled, (unkOrder.Length > 0 ? txtDnsOrder : txtDnsDisabled).Box, lblDnsValidation);
    return;
   }
   string prevPool = settings.BetaCustomDnsPool;
   string prevOrder = settings.BetaDnsProviderOrder;
   string prevDisabled = settings.BetaDisabledDnsProviders;
   settings.BetaCustomDnsPool = rawPool;
   settings.BetaDnsProviderOrder = rawOrder;
   settings.BetaDisabledDnsProviders = rawDisabled;
   var saveRes = SaveAndSync();
   if (saveRes == SaveSyncResult.SaveFailed) {
    settings.BetaCustomDnsPool = prevPool;
    settings.BetaDnsProviderOrder = prevOrder;
    settings.BetaDisabledDnsProviders = prevDisabled;
    lblDnsValidation.ForeColor = Theme.Red;
    lblDnsValidation.Text = BetaText("Не удалось сохранить серверы.", "Failed to save DNS pool settings.");
    ReflowCards();
    EnsureErrorFieldVisible(lblDnsValidation, btnSaveDns, txtDnsPool, lblDnsValidation);
    return;
   }
   svc?.ResolverPool.InvalidateAll();
   cleanDnsPool = txtDnsPool.Box.Text ?? "";
   cleanDnsOrder = txtDnsOrder.Box.Text ?? "";
   cleanDnsDisabled = txtDnsDisabled.Box.Text ?? "";
   if (saveRes == SaveSyncResult.SavedSyncFailed) {
    lblDnsValidation.ForeColor = Theme.Amber;
    lblDnsValidation.Text = BetaText("Серверы сохранены, но служба не обновилась.", "Pool saved, but service sync failed.");
   } else {
    lblDnsValidation.ForeColor = Theme.Green;
    lblDnsValidation.Text = BetaText($"Серверы сохранены. Добавлено своих: {custom.Length}", $"Pool saved · custom entries: {custom.Length}");
   }
   RefreshStatusAndFastViews();
   ReflowCards();
  }

  static BetaResolverEntry[] BuildAllPoolCandidates(string customCsv) =>
   BetaResolverPool.BuildPoolFromCatalog(new AppSettings { BetaCustomDnsPool = customCsv });

  void OpenExtensionDirUi() {
   string dir = BetaBrowserExtension.DefaultExtensionDir;
   if (!Directory.Exists(dir)) {
    lblExtStatus.ForeColor = Theme.Muted;
    lblExtStatus.Text = BetaText("Папка прежних установок отсутствует.", "No earlier installation folder found.");
    ReflowCards();
    return;
   }
   try {
    Process.Start(new ProcessStartInfo { FileName = "explorer.exe", Arguments = "\"" + dir + "\"", UseShellExecute = true });
   } catch (Exception ex) {
    lblExtStatus.ForeColor = Theme.Red;
    lblExtStatus.Text = BetaLogScrubber.Scrub(ex.Message);
    ReflowCards();
   }
  }

  void RemoveExtensionFilesUi() {
   if (!Directory.Exists(BetaBrowserExtension.DefaultExtensionDir)) {
    lblExtStatus.ForeColor = Theme.Muted;
    lblExtStatus.Text = BetaText("Файлы прежней установки отсутствуют.", "Earlier installation files are already absent.");
    ReflowCards();
    return;
   }
   if (!CompactDialog.Confirm(this, Text,
    BetaText("Удалить файлы прежней установки, созданные AGDNS?\n\nФайлы, изменённые вами вручную, останутся на диске.",
             "Remove earlier AGDNS installation files?\n\nFiles you edited manually will be preserved."),
    BetaText("Удалить", "Remove"), BetaText("Отмена", "Cancel"), danger: true, defaultNo: true)) return;
   var res = BetaBrowserExtension.RemoveExtensionFiles();
   if (res.Ok) {
    lblExtStatus.ForeColor = Theme.Green;
    lblExtStatus.Text = res.Message == "ALREADY_ABSENT"
     ? BetaText("Файлы прежней установки отсутствуют.", "Earlier installation files are already absent.")
     : BetaText("Файлы AGDNS удалены.", "AGDNS files removed.");
   } else {
    lblExtStatus.ForeColor = Theme.Amber;
    if (res.Message.StartsWith("MODIFIED_FILES_RETAINED:", StringComparison.Ordinal))
     lblExtStatus.Text = BetaText("Изменённые файлы сохранены: ", "Modified files preserved: ") + res.Message.Substring("MODIFIED_FILES_RETAINED:".Length);
    else lblExtStatus.Text = res.Message switch {
     "RECEIPT_MISSING" => BetaText("Квитанция прежней установки не найдена. Файлы не изменены.", "No earlier-install receipt found. Files were not changed."),
     "RECEIPT_INVALID" => BetaText("Квитанция повреждена. Файлы не изменены.", "The receipt is invalid. Files were not changed."),
     "ACCESS_DENIED" => BetaText("Не удалось удалить файлы: нет доступа. Закройте браузер и повторите.", "Could not remove files: access denied. Close the browser and try again."),
     "IO_ERROR" => BetaText("Не удалось удалить файлы. Закройте браузер и повторите.", "Could not remove files. Close the browser and try again."),
     "UNSAFE_PATH" => BetaText("Путь содержит ссылку или перенаправление; удаление отменено.", "The path contains a link or redirection; removal cancelled."),
     "INVALID_PATH" => BetaText("Недопустимый путь папки прежней установки.", "The earlier-install folder path is invalid."),
     _ => BetaText("Не удалось удалить файлы прежней установки.", "Could not remove earlier-install files.")
    };
   }
   ReflowCards();
  }

  void UnregisterNativeHostUi() {
   var r = BetaBrowserExtension.UnregisterNativeHostHkcuDetailed();
   lblExtStatus.ForeColor = r.Ok ? Theme.Muted : Theme.Amber;
   lblExtStatus.Text = r.Code switch {
    "REMOVED" => BetaText($"Привязка браузера удалена (веток: {r.Removed}).", $"Browser binding removed ({r.Removed} key(s))."),
    "ALREADY_ABSENT" => BetaText("Привязка браузера от AGDNS отсутствует.", "No AGDNS browser binding found."),
    "REMOVED_WITH_FOREIGN_KEPT" => BetaText($"Удалено веток: {r.Removed}; чужая запись сохранена ({r.ForeignKept}).", $"Removed {r.Removed}; foreign entry kept ({r.ForeignKept})."),
    "FOREIGN_KEPT" => BetaText("Обнаружена чужая привязка браузера — ничего не удалено.", "Foreign browser binding detected — nothing removed."),
    _ => BetaText("Не удалось обновить реестр HKCU.", "Could not update HKCU registry.")
   };
   ReflowCards();
  }

  void SaveSetupGuideUi() {
   using var dlg = new SaveFileDialog { Filter = "HTML (*.html)|*.html", FileName = "agdns-beta-extension-guide.html" };
   if (dlg.ShowDialog(this) != DialogResult.OK) return;
   try {
    string html = BetaBrowserExtension.GenerateOfflineSetupGuideHtml(L.En ? "en" : "ru");
    BetaAtomicFile.WriteUtf8Atomic(dlg.FileName, html, withBom: false);
    lblExtStatus.ForeColor = Theme.Green;
    lblExtStatus.Text = BetaText("Инструкция сохранена: ", "Guide saved: ") + Path.GetFileName(dlg.FileName);
   } catch (Exception ex) {
    lblExtStatus.ForeColor = Theme.Red;
    lblExtStatus.Text = BetaLogScrubber.Scrub(ex.Message);
   }
   ReflowCards();
  }

  static string ManualInstallErrorText(string errorCode) => errorCode switch {
   "EMPTY" => BetaText("Папка установки: введите путь или нажмите «Обзор…».", "Install folder: enter a path or click Browse…"),
   "INVALID_PATH" => BetaText("Папка установки: недопустимый путь — проверьте символы и формат.", "Install folder: invalid path — check characters and format."),
   "SYSTEM_DIR" => BetaText("Папка установки: системная папка Windows запрещена.", "Install folder: Windows system folder is not allowed."),
   "NOT_FOUND" => BetaText("Папка установки: путь не найден на диске. Проверьте путь или выберите папку через «Обзор…».", "Install folder: path was not found. Check the path or pick a folder with Browse…"),
   "ACCESS_DENIED" => BetaText("Папка установки: нет доступа к папке. Проверьте права и повторите.", "Install folder: access denied. Check permissions and try again."),
   "UNSAFE_PATH" => BetaText("Папка установки: путь содержит ссылку или перенаправление — выберите обычную папку.", "Install folder: path contains a link or reparse point — choose a regular folder."),
   _ => BetaText("Папка установки: здесь не найдены файлы Antigravity, IDE или CLI. Укажите корневую папку установки.", "Install folder: no Antigravity, IDE, or CLI files were found here. Pick the install root folder.")
  };

  void AddManualInstall() {
   string raw = txtManualPath.Box.Text;
   string resolved = BetaTargetInspector.ResolveManualInstallRoot(raw, out string errCode);
   if (resolved == null) {
    lblManualValidation.ForeColor = errCode == "EMPTY" ? Theme.Amber : Theme.Red;
    lblManualValidation.Text = ManualInstallErrorText(errCode);
    ReflowCards();
    EnsureErrorFieldVisible(txtManualPath, txtManualPath.Box, lblManualValidation);
    return;
   }
   string rootPath = Path.GetPathRoot(resolved);
   if (!string.Equals(resolved, rootPath, StringComparison.OrdinalIgnoreCase)) resolved = resolved.TrimEnd(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar);
   if (settings.BetaManualInstalls.Contains(resolved, StringComparer.OrdinalIgnoreCase)) {
    lblManualValidation.ForeColor = Theme.Amber;
    lblManualValidation.Text = BetaText("Папка установки: этот путь уже добавлен в список.", "Install folder: this path is already in the list.");
    ReflowCards();
    EnsureErrorFieldVisible(txtManualPath, txtManualPath.Box, lblManualValidation);
    return;
   }
   settings.BetaManualInstalls.Add(resolved);
   var saveRes = SaveAndSync();
   if (saveRes == SaveSyncResult.SaveFailed) {
    settings.BetaManualInstalls.RemoveAll(p => string.Equals(p, resolved, StringComparison.OrdinalIgnoreCase));
    lblManualValidation.ForeColor = Theme.Red;
    lblManualValidation.Text = BetaText("Папка установки: не удалось сохранить список — предыдущие пути сохранены.", "Install folder: could not save the list — existing paths were kept.");
    RefreshStatusAndFastViews();
    ReflowCards();
    EnsureErrorFieldVisible(txtManualPath, txtManualPath.Box, lblManualValidation);
    return;
   }
   txtManualPath.Box.Text = "";
   lblManualValidation.ForeColor = saveRes == SaveSyncResult.SavedSyncFailed ? Theme.Amber : Theme.Green;
   lblManualValidation.Text = saveRes == SaveSyncResult.SavedSyncFailed
    ? BetaText("Папка добавлена, но служба не обновилась.", "Folder added, but service sync failed.")
    : BetaText("Папка добавлена.", "Folder added.");
   RefreshStatusAndFastViews();
   ReflowCards();
  }

  void BrowseManualInstall() {
   using var dlg = new FolderBrowserDialog {
    Description = BetaText("Выберите папку установки Antigravity, IDE или CLI", "Select Antigravity, IDE, or CLI installation folder"),
    UseDescriptionForTitle = true,
    ShowNewFolderButton = false
   };
   if (dlg.ShowDialog(this) != DialogResult.OK || string.IsNullOrWhiteSpace(dlg.SelectedPath)) return;
   txtManualPath.Box.Text = dlg.SelectedPath;
   AddManualInstall();
  }

  void ClearManualInstalls() {
   if (settings.BetaManualInstalls.Count == 0) return;
   if (!CompactDialog.Confirm(this, Text,
    BetaText($"Очистить список ручных папок ({settings.BetaManualInstalls.Count})?", $"Clear all manual installation paths ({settings.BetaManualInstalls.Count})?"),
    BetaText("Очистить", "Clear"), BetaText("Отмена", "Cancel"), danger: true, defaultNo: true)) return;
   var prev = settings.BetaManualInstalls.ToList();
   settings.BetaManualInstalls.Clear();
   if (SaveAndSync() == SaveSyncResult.SaveFailed) {
    settings.BetaManualInstalls.AddRange(prev);
    lblManualValidation.ForeColor = Theme.Red;
    lblManualValidation.Text = BetaText("Не удалось очистить список — предыдущие пути сохранены.", "Could not clear the list — existing paths were kept.");
    RefreshStatusAndFastViews();
    ReflowCards();
    EnsureErrorFieldVisible(lblManualValidation, txtManualPath.Box, lblManualValidation);
   } else {
    lblManualValidation.ForeColor = Theme.Muted;
    lblManualValidation.Text = BetaText("Список ручных путей очищен. Файлы на диске не удалены.", "Manual path list cleared. Files on disk were not deleted.");
    RefreshStatusAndFastViews();
    ReflowCards();
   }
  }

  async Task CheckEgressAsync() {
   btnCheckEgress.Enabled = false;
   lblEgressResult.ForeColor = Theme.Muted;
   lblEgressResult.Text = BetaText("Проверяю маршрут Windows…", "Checking Windows egress…");
   ReflowCards();
   try {
    var snap = await Task.Run(BetaPortDiagnostics.MeasureWindowsEgress);
    if (disposedResources || IsDisposed) return;
    string vpn = snap.VpnActive
     ? (snap.ActiveTunnelProducts.Length > 0 ? BetaText("да (", "yes (") + string.Join(", ", snap.ActiveTunnelProducts) + ")" : BetaText("да", "yes"))
     : BetaText("нет", "no");
    lblEgressResult.ForeColor = Theme.TextSub;
    lblEgressResult.Text = BetaText(
     $"VPN: {vpn} · Интерфейс: #{snap.BestIfIndex} · IPv6: {(snap.HasGlobalIpv6 ? "глобальный" : "нет")}",
     $"VPN: {vpn} · Interface: #{snap.BestIfIndex} · IPv6: {(snap.HasGlobalIpv6 ? "global" : "none")}");
   } catch (Exception ex) {
    if (!disposedResources && !IsDisposed) {
     lblEgressResult.ForeColor = Theme.Red;
     lblEgressResult.Text = BetaLogScrubber.Scrub(ex.Message);
    }
   } finally {
    if (!disposedResources && !IsDisposed) {
     btnCheckEgress.Enabled = true;
     ReflowCards();
    }
   }
  }

  bool TryGetCurrentReportText(out string reportText) {
   reportText = null;
   if (disposedResources || IsDisposed || !reportReady || cachedReportGen != Volatile.Read(ref refreshGen)) return false;
   if (string.IsNullOrEmpty(cachedReportText)) return false;
   reportText = NormalizeReportText(cachedReportText);
   return reportText.Length > 0;
  }

  void MarkReportRefreshing() {
   reportReady = false;
   cachedReportGen = -1;
   cachedReportText = "";
   txtReport.Text = "";
   reportScroll?.SyncFromTarget();
   if (btnCopyRep != null) btnCopyRep.Enabled = false;
   if (btnSaveRep != null) btnSaveRep.Enabled = false;
   lblReportStatus.ForeColor = Theme.Muted;
   lblReportStatus.Text = BetaText("Собираю отчёт…", "Building report…");
  }

  void RefreshReportPresentation() {
   bool current = reportReady && cachedReportGen == Volatile.Read(ref refreshGen) && !disposedResources && !IsDisposed && !string.IsNullOrEmpty(cachedReportText);
   string view = current ? NormalizeReportText(cachedReportText) : "";
   if (!string.Equals(txtReport.Text, view, StringComparison.Ordinal)) {
    txtReport.Text = view;
    reportScroll?.SyncFromTarget();
   }
   if (btnCopyRep != null) btnCopyRep.Enabled = view.Length > 0;
   if (btnSaveRep != null) btnSaveRep.Enabled = view.Length > 0;
   if (current && (lblReportStatus.ForeColor == Theme.Muted || string.IsNullOrEmpty(lblReportStatus.Text) ||
       lblReportStatus.Text == BetaText("Собираю отчёт…", "Building report…") || lblReportStatus.Text == BetaText("Отчёт ещё не собран.", "Report is not built yet."))) {
    lblReportStatus.ForeColor = Theme.Muted;
    lblReportStatus.Text = BetaText("Отчёт готов.", "Report ready.");
   }
  }

  void CopyReportUi() {
   if (!TryGetCurrentReportText(out string reportText)) return;
   bool ok = MainForm.TryCopyText(reportText);
   lblReportStatus.ForeColor = ok ? Theme.Green : Theme.Amber;
   lblReportStatus.Text = ok
    ? BetaText("Отчёт скопирован в буфер обмена.", "Report copied to clipboard.")
    : BetaText("Буфер обмена занят.", "Clipboard is busy.");
   ReflowCards();
  }

  string PickReportSavePath() {
#if TESTS
   if (ReportSavePathPickerForTest != null) return ReportSavePathPickerForTest();
#endif
   using var dlg = new SaveFileDialog { Filter = "Text (*.txt)|*.txt", FileName = "agdns-beta-report.txt" };
   return dlg.ShowDialog(this) == DialogResult.OK ? dlg.FileName : null;
  }

  void SaveReportUi() {
   if (!TryGetCurrentReportText(out string reportText)) return;
   string fileName = PickReportSavePath();
   if (string.IsNullOrWhiteSpace(fileName)) return;
   try {
    BetaAtomicFile.WriteUtf8Atomic(fileName, reportText, withBom: true);
    lblReportStatus.ForeColor = Theme.Green;
    lblReportStatus.Text = BetaText("Отчёт сохранён: ", "Report saved: ") + Path.GetFileName(fileName);
   } catch (Exception ex) {
    lblReportStatus.ForeColor = Theme.Red;
    lblReportStatus.Text = BetaLogScrubber.Scrub(ex.Message);
   }
   ReflowCards();
  }

  void RefreshStatusAndFastViews() {
   var now = DateTime.UtcNow;
   var logs = settings.BetaClientLogDiagnostics ? (svc?.LastLogSummary ?? new BetaLogSummary()) : new BetaLogSummary();
   var gate = cachedGateSnapshot;
   var v = BetaStatusEngine.Evaluate(new BetaStatusInput {
    NowUtc = now,
    BetaEnabled = settings.BetaFeaturesEnabled,
    ProxyWanted = settings.BetaLocalProxy,
    ServiceHealthy = !(settings.BetaLocalProxy && svc != null && !svc.ProxyRunning),
    WslBackendDetected = cachedWslDetected,
    Logs = logs,
    Gate = gate
   });

   if (stoppedUnsavedNotice) {
    statusDot.DotColor = Theme.Amber;
    lblStatusBanner.ForeColor = Theme.Amber;
    lblStatusBanner.Text = BetaText("Службы остановлены, настройки не сохранены", "Services stopped, settings not saved");
    lblStatusDetail.Text = BetaText(
     "Локальные службы остановлены сейчас. Сохранённые настройки не изменились и применятся при следующем запуске.",
     "Local services are stopped now. Saved settings did not change and will apply on the next start.");
   } else if (!string.IsNullOrEmpty(lastSyncError)) {
    statusDot.DotColor = lastSyncFailedAfterSave ? Theme.Amber : Theme.Red;
    lblStatusBanner.ForeColor = lastSyncFailedAfterSave ? Theme.Amber : Theme.Red;
    lblStatusBanner.Text = lastSyncFailedAfterSave
     ? BetaText("Настройки сохранены, но служба не обновилась", "Settings saved, but the service did not update")
     : BetaText("Настройки не сохранены", "Settings not saved");
    lblStatusDetail.Text = lastSyncError;
   } else {
    Color tone = v.Tone switch { BetaStatusTone.Ok => Theme.Green, BetaStatusTone.Action => Theme.Red, BetaStatusTone.Fixing => Theme.Amber, _ => Theme.Muted };
    statusDot.DotColor = tone;
    lblStatusBanner.ForeColor = tone;
    lblStatusBanner.Text = BetaStatusLocalizer.Title(v);
    string detail = BetaStatusLocalizer.Detail(v);
    if (v.Code == "READY_UNPROVEN") {
     lblStatusBanner.Text = settings.BetaClientLogDiagnostics
      ? BetaText("Ответов пока нет", "No replies yet")
      : BetaText("Бета-функции включены", "Beta features are on");
     detail = settings.BetaClientLogDiagnostics
      ? BetaText("Отправьте сообщение в приложении, чтобы проверить ответ.", "Send a message in the app to check for a reply.")
      : "";
    }
    lblStatusDetail.Text = detail;
   }

   lblStatusCode.Text = v.Tone == BetaStatusTone.Action || v.Tone == BetaStatusTone.Fixing
    ? BetaText("Код диагностики: ", "Diagnostic code: ") + v.Code : "";
   var active = new List<string>();
   bool gwOn = svc?.ProxyRunning == true, dnsOn = svc?.DnsRelayRunning == true, doorOn = svc?.LoopbackDoorRunning == true;
   if (gwOn) active.Add(BetaText("Прокси", "Proxy") + " 127.0.0.1:" + svc.ProxyPort);
   if (dnsOn) active.Add("DNS 127.0.0.53:" + svc.DnsRelayPort);
   if (doorOn) active.Add(BetaText("Порт 443", "Port 443"));
   lblStatusServices.Text = string.Join("  ·  ", active);

   var currentBlockers = svc?.CurrentBlockers ?? Array.Empty<BetaPortBlocker>();
   var proxyBlocker = currentBlockers.FirstOrDefault(b => b.Slot == "proxy");
   var dnsBlocker = currentBlockers.FirstOrDefault(b => b.Slot == "dns");
   var doorBlocker = currentBlockers.FirstOrDefault(b => b.Slot == "door");
   lblStatusBlocker.Text = string.Join("\n", currentBlockers.Select(BetaPortDiagnostics.LocalizeHint).Where(s => !string.IsNullOrWhiteSpace(s)));

   if (storedUpstreamUnreadable && (settings.BetaLocalProxy || gwOn)) {
    lblProxyDirectNote.Text = L.T("Укажите прокси заново или удалите адрес");
   } else if (gwOn && !cachedHasUpstream) {
    lblProxyDirectNote.Text = L.T("Без внешнего прокси подключение прямое");
   } else {
    lblProxyDirectNote.Text = "";
   }

   if (doorOn) {
    tgDoor.Subtitle = BetaText($"{LoopbackRangeLabel()} → прокси :{svc.ProxyPort}", $"{LoopbackRangeLabel()} → proxy :{svc.ProxyPort}");
    tgDoor.SubtitleColor = Theme.Green;
   } else if (settings.BetaLoopbackDoor && !gwOn) {
    tgDoor.Subtitle = BetaText("Ожидает включения прокси", "Waiting for proxy to start");
    tgDoor.SubtitleColor = Theme.Amber;
   } else if (settings.BetaLoopbackDoor && doorBlocker != null) {
    tgDoor.Subtitle = BetaText("Порт 443 занят или недоступен", "Port 443 busy or blocked");
    tgDoor.SubtitleColor = Theme.Amber;
   } else {
    tgDoor.Subtitle = BetaText($"{LoopbackRangeLabel()} → прокси", $"{LoopbackRangeLabel()} → proxy");
    tgDoor.SubtitleColor = Theme.Muted;
   }

   if (gwOn) {
    tgProxy.Subtitle = $"127.0.0.1:{svc.ProxyPort} · " + BetaText("активен", "active");
    tgProxy.SubtitleColor = Theme.Green;
   } else if (settings.BetaLocalProxy && proxyBlocker != null) {
    tgProxy.Subtitle = BetaText("Порт занят или недоступен", "Port busy or blocked");
    tgProxy.SubtitleColor = Theme.Amber;
   } else {
    tgProxy.Subtitle = L.T("Адрес 127.0.0.1:53129");
    tgProxy.SubtitleColor = Theme.Muted;
   }

   if (dnsOn) {
    tgDnsRelay.Subtitle = $"127.0.0.53:{svc.DnsRelayPort} · " + BetaText("активен", "active");
    tgDnsRelay.SubtitleColor = Theme.Green;
   } else if (settings.BetaLocalDnsRelay && dnsBlocker != null) {
    tgDnsRelay.Subtitle = BetaText("Порт занят или недоступен", "Port busy or blocked");
    tgDnsRelay.SubtitleColor = Theme.Amber;
   } else {
    tgDnsRelay.Subtitle = L.T("Адрес 127.0.0.53:53");
    tgDnsRelay.SubtitleColor = Theme.Muted;
   }

   lblDnsBlocker.Text = dnsBlocker != null ? BetaPortDiagnostics.LocalizeHint(dnsBlocker) : "";
   var activePool = BetaResolverPool.BuildPoolFromCatalog(settings);
   int customActive = activePool.Count(e => e.Id.StartsWith("custom-", StringComparison.OrdinalIgnoreCase));
   int builtinActive = activePool.Length - customActive;
   lblDnsPoolSummary.ForeColor = activePool.Length == 0 ? Theme.Amber : Theme.TextSub;
   // F18 (G09): exact recipients, protocol and plain-UDP nature are visible before enabling.
   string PoolRecipient(BetaResolverEntry e) {
    string ep = e.Endpoint ?? "";
    if (e.Kind == BetaResolverKind.Doh && Uri.TryCreate(ep, UriKind.Absolute, out var uri)) ep = uri.Host;
    string proto = e.Kind == BetaResolverKind.Udp ? "UDP" : e.Kind == BetaResolverKind.Dot ? "DoT" : "DoH";
    string code = !string.IsNullOrWhiteSpace(e.Slot) ? e.Slot : e.Id;
    return (!string.IsNullOrWhiteSpace(code) ? code + ": " : "") + ep + " (" + proto + ")";
   }
   bool anyPlainUdp = activePool.Any(e => e.Kind == BetaResolverKind.Udp);
   lblDnsPoolSummary.Text = activePool.Length == 0
    ? BetaText("Все DNS-серверы отключены.", "Active pool is empty — all providers are disabled.")
    : BetaText($"Выбрано серверов: встроенных {builtinActive} · своих {customActive}", $"Active pool: {builtinActive} built-in · {customActive} custom")
     + " · " + string.Join(", ", activePool.Select(PoolRecipient))
     + (anyPlainUdp ? BetaText(" · UDP идёт открытым текстом, без шифрования", " · UDP is sent unencrypted") : "");

   if (btnFooterStopAll != null) btnFooterStopAll.Enabled = gwOn || dnsOn || doorOn || settings.BetaLocalProxy || settings.BetaLocalDnsRelay || settings.BetaLoopbackDoor;

   RebuildRouteRows(gate?.Routes);
   RebuildManualRowsIfNeeded();

   string logWriteErr = svc?.Log?.LastWriteError;
   string logErrText = BetaReportBuilder.FormatLogWriteError(logWriteErr, L.En);
   if (!string.IsNullOrEmpty(logErrText)) {
    tgCompactLog.Subtitle = BetaText("Ошибка записи журнала: ", "Log write error: ") + logErrText;
    tgCompactLog.SubtitleColor = Theme.Amber;
   } else {
    tgCompactLog.Subtitle = BetaText("Без повторов в течение 30 секунд, до 64 КБ", "Skip repeats for 30 seconds, up to 64 KB");
    tgCompactLog.SubtitleColor = Theme.Muted;
   }
   string logErrLine = !string.IsNullOrEmpty(logErrText)
    ? BetaText("Журнал AGDNS (в памяти): ", "AGDNS log (in memory only): ") + logErrText
    : "";

   if (!cachedHygieneLoaded) {
    lblHygiene.Text = BetaText("Собираю сведения о системе…", "Reading system status…");
    lblTargets.Text = logErrLine;
   } else {
    lblHygiene.Text = cachedHygieneText;
    lblTargets.Text = string.IsNullOrEmpty(logErrLine)
     ? cachedTargetsText
     : (string.IsNullOrEmpty(cachedTargetsText) ? logErrLine : cachedTargetsText + "\n" + logErrLine);
   }
   RefreshReportPresentation();
  }

  static string NormalizeReportText(string s) =>
   string.IsNullOrEmpty(s) ? "" : s.Replace("\r\n", "\n").Replace("\r", "\n").Replace("\n", "\r\n");

  void RefreshGateSnapshotAsync() {
   if (svc == null || disposedResources || IsDisposed || !IsHandleCreated) return;
   int gen = Interlocked.Increment(ref gateGen);
   _ = Task.Run(() => {
    try {
     var snap = svc.BuildSnapshot();
     if (disposedResources || IsDisposed || gen != Volatile.Read(ref gateGen) || !IsHandleCreated) return;
     BeginInvoke(new Action(() => {
      if (disposedResources || IsDisposed || gen != Volatile.Read(ref gateGen)) return;
      cachedGateSnapshot = snap;
      RefreshStatusAndFastViews();
      ReflowCards();
     }));
    } catch { }
   });
  }

  void RefreshAll(bool forceBackgroundProbe) {
#if TESTS
   if (SuppressBackgroundProbeForTest && forceBackgroundProbe) {
    RefreshStatusAndFastViews();
    ReflowCards();
    return;
   }
#endif
   if (forceBackgroundProbe) {
    Interlocked.Increment(ref refreshGen);
    MarkReportRefreshing();
   }
   RefreshStatusAndFastViews();
   ReflowCards();
   if (!forceBackgroundProbe) return;
   int gen = Volatile.Read(ref refreshGen);
   bool scanLogs = settings.BetaFeaturesEnabled && settings.BetaClientLogDiagnostics;
   var alertsSnapshot = svc?.LastBuildAlerts?.ToArray() ?? Array.Empty<string>();
   int manualCount = settings.BetaManualInstalls?.Count ?? 0;
   bool enSnapshot = L.En;
   _ = Task.Run(() => {
    string T(string ru, string en) => enSnapshot ? en : ru;
#if TESTS
    if (ReportProducerForTest != null) {
     try {
      string testReport = ReportProducerForTest(gen).GetAwaiter().GetResult();
      if (disposedResources || IsDisposed || gen != Volatile.Read(ref refreshGen) || !IsHandleCreated) return;
      try {
       BeginInvoke(new Action(() => {
        if (disposedResources || IsDisposed || gen != Volatile.Read(ref refreshGen)) return;
        cachedReportText = testReport ?? "";
        cachedReportGen = gen;
        reportReady = cachedReportText.Length > 0;
        cachedHygieneLoaded = true;
        cachedHygieneText = "";
        cachedTargetsText = "";
        lblReportStatus.ForeColor = Theme.Muted;
        lblReportStatus.Text = BetaText("Отчёт готов.", "Report ready.");
        RefreshStatusAndFastViews();
        ReflowCards();
       }));
      } catch { }
     } catch (Exception ex) {
      if (disposedResources || IsDisposed || gen != Volatile.Read(ref refreshGen) || !IsHandleCreated) return;
      string testErr = BetaLogScrubber.Scrub(ex.Message);
      try {
       BeginInvoke(new Action(() => {
        if (disposedResources || IsDisposed || gen != Volatile.Read(ref refreshGen)) return;
        cachedReportText = "";
        cachedReportGen = -1;
        reportReady = false;
        cachedHygieneLoaded = true;
        cachedHygieneText = "";
        cachedTargetsText = "";
        lblReportStatus.ForeColor = Theme.Red;
        lblReportStatus.Text = BetaText("Не удалось обновить отчёт. Повторите попытку", "Report refresh failed. Try again")
         + (testErr.Length > 0 ? " · " + testErr : "");
        RefreshStatusAndFastViews();
        ReflowCards();
       }));
      } catch { }
     }
     return;
    }
#endif
    try {
     bool wsl = BetaTargetInspector.DetectWslBackend();
     var gate = svc?.BuildSnapshot();
     string rawSysProxy = BetaNetworkHygiene.ReadSystemProxySummary();
     string sysProxy = BetaNetworkHygiene.LocalizeSystemProxySummary(rawSysProxy, enSnapshot);
     bool ipv6 = BetaNetworkHygiene.HasGlobalIpv6Address();
     bool? lua = BetaNetworkHygiene.ReadEnableLua();
     string luaStr = lua == true ? T("вкл.", "on") : lua == false ? T("выкл.", "off") : "—";
     string rawAgLs = BetaNetworkHygiene.CheckAgLsProxyEnv(null);
     string agLs = rawAgLs == "not set" ? T("не задана", "not set") : rawAgLs;
     bool foreignHttps = BetaNetworkHygiene.HasForeignHttpsProxy(null);
     var eg = BetaPortDiagnostics.MeasureWindowsEgress();
     var legacyPol = BetaNetworkHygiene.AuditLegacyBrowserPolicies();
     var busyUpd = BetaTargetInspector.DetectBusyUpdaters();
     var exts = BetaTargetInspector.DiscoverEditorExtensions();
     var logsObj = scanLogs ? BetaLogAnalyzer.ScanFiles(BetaLogAnalyzer.DiscoverClientLogs(), DateTime.UtcNow) : new BetaLogSummary();
     int logsSnapshot = scanLogs ? (logsObj.FilesScanned?.Length ?? 0) : -1;
     string hyg = $"{T("Системный прокси", "System proxy")}: {sysProxy} · IPv6: {(ipv6 ? T("глобальный", "global") : T("нет", "none"))} · UAC: {luaStr}\n" +
                  $"{T("Прокси клиента (AG_LS_PROXY)", "Client proxy (AG_LS_PROXY)")}: {agLs} · {T("Старые политики браузеров", "Legacy browser policies")}: {legacyPol.Length}";
     string logLine = logsSnapshot >= 0
      ? T($"Проверено журналов: {logsSnapshot}", $"Client log files scanned: {logsSnapshot}")
      : T("Поиск ошибок выключен", "Log analyzer disabled");
     string alertsText = alertsSnapshot.Length > 0
      ? "\n" + T("Изменились файлы: ", "Changed files: ") + string.Join(", ", alertsSnapshot)
      : "";
     string tgts = $"{logLine}\n" +
                   $"{T("Обновляются сейчас", "Busy updaters")}: {(busyUpd.Length == 0 ? T("нет", "none") : string.Join(", ", busyUpd))}\n" +
                   $"{T("Расширения редакторов", "Editor extensions")}: {(exts.Length == 0 ? T("нет", "none") : string.Join(", ", exts.Take(4)))}\n" +
                   $"{T("Добавлено папок", "Manual folders")}: {manualCount}{alertsText}";
     var reportSnap = new BetaReportSnapshot {
      Logs = logsObj,
      Gate = gate,
      WslBackendDetected = wsl,
      SystemProxySummary = rawSysProxy,
      GlobalIpv6 = ipv6,
      EnableLua = lua,
      Egress = eg,
      AgLsProxy = rawAgLs,
      ForeignHttpsProxy = foreignHttps,
      BusyUpdaters = busyUpd,
      EditorExtensions = exts,
      LegacyBrowserPolicies = legacyPol,
      LastLogWriteError = svc?.Log?.LastWriteError
     };
     string report = BetaReportBuilder.BuildRedactedReport(settings, svc, reportSnap);
     if (disposedResources || IsDisposed || gen != Volatile.Read(ref refreshGen) || !IsHandleCreated) return;
     try {
      BeginInvoke(new Action(() => {
       if (disposedResources || IsDisposed || gen != Volatile.Read(ref refreshGen)) return;
       cachedWslDetected = wsl;
       cachedGateSnapshot = gate;
       cachedHygieneText = hyg;
       cachedTargetsText = tgts;
       cachedReportText = report;
       cachedReportGen = gen;
       reportReady = true;
       cachedHygieneLoaded = true;
       lblReportStatus.ForeColor = Theme.Muted;
       lblReportStatus.Text = BetaText("Отчёт готов.", "Report ready.");
       RefreshStatusAndFastViews();
       ReflowCards();
      }));
     } catch { }
    } catch (Exception ex) {
     if (disposedResources || IsDisposed || gen != Volatile.Read(ref refreshGen) || !IsHandleCreated) return;
     string errMsg = BetaLogScrubber.Scrub(ex.Message);
     try {
      BeginInvoke(new Action(() => {
       if (disposedResources || IsDisposed || gen != Volatile.Read(ref refreshGen)) return;
       cachedHygieneText = T("Не удалось собрать сведения о системе: ", "Could not read system status: ") + errMsg;
       cachedTargetsText = "";
       cachedReportText = "";
       cachedReportGen = -1;
       reportReady = false;
       cachedHygieneLoaded = true;
       lblHygiene.Text = cachedHygieneText;
       lblTargets.Text = "";
       lblReportStatus.ForeColor = Theme.Red;
       lblReportStatus.Text = BetaText("Не удалось обновить отчёт. Повторите попытку", "Report refresh failed. Try again")
        + (errMsg.Length > 0 ? " · " + errMsg : "");
       RefreshStatusAndFastViews();
       ReflowCards();
      }));
     } catch { }
    }
   });
  }

  // Exact sequential card layout executed cleanly on every DPI/resize/state update.
  void LayoutAllCards(Panel host) {
   float k = Theme.ScaleOf(this);
   int S(int v) => Math.Max(1, (int)Math.Round(v * k));
   bool compact = host.Height < S(430);
   int margin = S(14), inPad = S(12), cardGap = S(compact ? 7 : 10), padY = S(compact ? 6 : 8);
   int scrollY = host.AutoScrollPosition.Y;
   int availW = Math.Max(S(260), host.ClientSize.Width);
   // Reserve the vertical scrollbar before expanding, while the viewport still has its old width.
   if (cards.Any(c => c.Header?.Expanded == true))
    availW = Math.Min(availW, host.Width - S(18));
   int cardW = Math.Max(1, availW - 2 * margin);
   int iw = Math.Max(1, cardW - 2 * inPad);
   int cy = S(4) + scrollY;
   bool anyExpanded = cards.Any(c => c.Header?.Expanded == true);
   for (int ci = 0; ci < cards.Count; ci++) {
    var sec = cards[ci];
    bool isGrouped = !anyExpanded && ci >= 1;
    int y = padY;
    if (sec.Header != null) {
     int headerH = Math.Max(S(compact ? 48 : 54), MeasureSingleLineHeight(sec.Header.Font) + MeasureSingleLineHeight(Theme.CachedPaintFont(Theme.RowSubPt, k)) + S(12));
     sec.Header.Bounds = new Rectangle(inPad, y, iw, headerH);
     sec.Header.Divider = sec.Header.Expanded || (isGrouped && ci < cards.Count - 1);
     y += headerH;
    }
    if (sec.Header == null || sec.Header.Expanded) {
     int h = 0;
     foreach (var fn in secLayouts[sec]) h += fn(0, h, iw, k, S);
     sec.Card.Bounds = new Rectangle(inPad, y, iw, h);
     y += h;
    }
    int cardH = y + (isGrouped ? 0 : padY);
    sec.Frame.Radius = Theme.SurfaceRadius;
    sec.Frame.Border = Theme.Divider;
    if (isGrouped) {
     bool first = ci == 1, last = ci == cards.Count - 1;
     sec.Frame.RoundTop = first;
     sec.Frame.RoundBottom = last;
     sec.Frame.DrawTopBorder = first;
     sec.Frame.DrawBottomBorder = last;
     sec.Frame.Bounds = new Rectangle(margin, cy, cardW, cardH);
     cy += cardH;
    } else {
     sec.Frame.RoundTop = true;
     sec.Frame.RoundBottom = true;
     sec.Frame.DrawTopBorder = true;
     sec.Frame.DrawBottomBorder = true;
     sec.Frame.Bounds = new Rectangle(margin, cy, cardW, cardH);
     cy += cardH + cardGap;
    }
    sec.Frame.Invalidate();
   }
   body.Invalidate();
  }

#if TESTS
  internal bool SuppressBackgroundProbeForTest;
  internal Action<AppSettings> SyncOverrideForTest;
  internal ToggleRow ToggleForTest(string key) => key switch {
   "proxy" => tgProxy, "door" => tgDoor, "strict" => tgStrictSys, "dns" => tgDnsRelay,
   "rotate" => tgDnsRotate, "logs" => tgLogs, "watcher" => tgWatcher, "compact" => tgCompactLog,
   _ => throw new ArgumentOutOfRangeException(nameof(key))
  };
  internal string SyncBannerTitleForTest => lblStatusBanner.Text;
  internal string SyncBannerDetailForTest => lblStatusDetail.Text;
  internal string StatusBlockerTextForTest => lblStatusBlocker.Text;
  internal string BypassCheckResultForTest => lblBypassResult.Text;
  internal void CheckBypassForTest(string target) { txtBypassTest.Box.Text = target ?? ""; CheckBypassRule(); }
  internal Func<bool> UdpWarningConfirmForTest;
  internal string DnsValidationTextForTest => lblDnsValidation.Text;
  internal string DnsPoolSummaryTextForTest => lblDnsPoolSummary.Text;
  internal void SaveDnsPoolForTest(string pool, string order = "", string disabled = "") {
   txtDnsPool.Box.Text = pool ?? "";
   txtDnsOrder.Box.Text = order ?? "";
   txtDnsDisabled.Box.Text = disabled ?? "";
   SaveDnsPool();
  }
  internal bool LastSyncFailedAfterSaveForTest => lastSyncFailedAfterSave;
  internal Func<int, Task<string>> ReportProducerForTest;
  internal Func<string> ReportSavePathPickerForTest;
  internal bool ReportReadyForTest => reportReady && cachedReportGen == Volatile.Read(ref refreshGen);
  internal int ReportGenerationForTest => Volatile.Read(ref refreshGen);
  internal string ReportViewForTest => txtReport.Text;
  internal string ReportStatusForTest => lblReportStatus.Text;
  internal bool ReportButtonsEnabledForTest => btnCopyRep.Enabled && btnSaveRep.Enabled;
  internal Func<bool> ConfirmDiscardForTest;
  internal string ManualValidationTextForTest => lblManualValidation.Text;
  internal string ManualPathFieldForTest => txtManualPath.Box.Text;
  internal void AddManualInstallForTest(string path) { txtManualPath.Box.Text = path ?? ""; AddManualInstall(); }
  internal string LogWriteErrorTargetsTextForTest => lblTargets.Text;
  internal string CompactLogSubtitleForTest => tgCompactLog.Subtitle;
  internal string[] RouteRowsTextForTest => routeRows.Select(r => $"{r.Name.Text}|{r.State.Text}|{r.Latency.Text}|{r.Counters.Text}|{r.Times.Text}").ToArray();
  internal void SetSampleRoutesForTest(BetaRouteRow[] routes) { RebuildRouteRows(routes); ReflowCards(); }
  internal void RefreshForTest() => RefreshAll(forceBackgroundProbe: true);
  internal void CopyReportForTest() => CopyReportUi();
  internal void SaveReportForTest() => SaveReportUi();
  internal void ToggleSectionForTest(int index) {
   if (index < 0 || index >= cards.Count) return;
   ToggleSection(cards[index]);
  }
  internal bool SectionExpandedForTest(int index) => index >= 0 && index < cards.Count && cards[index].Header != null && cards[index].Header.Expanded;
  internal Rectangle ControlBoundsInBodyForTest(Control c) {
   if (c == null) return Rectangle.Empty;
   Point p = ControlViewportPoint(c);
   return new Rectangle(p.X, p.Y, c.Width, c.Height);
  }
  internal Rectangle BodyClientRectangleForTest => body.ClientRectangle;
  internal Rectangle FooterBoundsForTest => footerPanel.Bounds;
  internal Control DnsPoolBoxForTest => txtDnsPool.Box;
  internal Control DnsValidationLabelForTest => lblDnsValidation;
  internal Control ActiveControlForTest => ActiveControl;
  internal void SetDraftFieldsForTest(string upstream, string bypass, string bypassTest, string dnsPool, string dnsOrder, string dnsDisabled, string manualPath) {
   txtUpstream.Box.Text = upstream ?? "";
   txtBypass.Box.Text = bypass ?? "";
   txtBypassTest.Box.Text = bypassTest ?? "";
   txtDnsPool.Box.Text = dnsPool ?? "";
   txtDnsOrder.Box.Text = dnsOrder ?? "";
   txtDnsDisabled.Box.Text = dnsDisabled ?? "";
   txtManualPath.Box.Text = manualPath ?? "";
  }
  internal string UpstreamFieldForTest => txtUpstream.Box.Text;
  internal string BypassFieldForTest => txtBypass.Box.Text;
  internal string DnsPoolFieldForTest => txtDnsPool.Box.Text;
  internal string DnsOrderFieldForTest => txtDnsOrder.Box.Text;
  internal string DnsDisabledFieldForTest => txtDnsDisabled.Box.Text;
  internal string ProxyValidationForTest => lblProxyValidation.Text;
  internal string ProxyDirectNoteTextForTest => lblProxyDirectNote.Text;
  internal bool StoredProxyUnreadableForTest => storedUpstreamUnreadable;
  internal void StopAllBetaServicesForTest() => StopAllBetaServices();
  internal void SaveProxyAndBypassForTest(string upstream, string bypass, Func<string, string> protectOverride = null) {
   txtUpstream.Box.Text = upstream ?? "";
   txtBypass.Box.Text = bypass ?? "";
   var prev = protectUpstream;
   if (protectOverride != null) protectUpstream = protectOverride;
   try { SaveProxyAndBypass(); } finally { protectUpstream = prev; }
  }
  internal void ClearUpstreamForTest() => ClearUpstream();
  internal Rectangle ChromeBarBoundsForTest => Controls.OfType<Panel>().FirstOrDefault(p => p != footerPanel && p != body)?.Bounds ?? Rectangle.Empty;
  internal Rectangle HeaderLabelBoundsForTest => headerLabel?.Bounds ?? Rectangle.Empty;
  internal bool HasHorizontalScrollForTest => body.HorizontalScroll.Visible || body.AutoScrollMinSize.Width > 0;
  internal void CheckSectionsForTest(Action<int> capture) {
   if (HasHorizontalScrollForTest || cards.Count != 6 || cards.Skip(1).Any(s => s.Card.Visible)) throw new InvalidOperationException("Beta overview");
   // A2: deferred browser extension toggles/generators must not exist anywhere in Beta Center.
   if (cards[3].Header.Text != L.T("Прежние установки") ||
       cards[3].Card.Controls.OfType<ToggleRow>().Any() ||
       cards[3].Card.Controls.OfType<TableLayoutPanel>().SelectMany(t => t.Controls.OfType<PillButton>()).Any(b => b.Text.Contains("PAC") || b.Text.Contains("Создать") || b.Text.Contains("Generate")))
    throw new InvalidOperationException("Beta earlier-installs card carries removed extension controls");
   txtBypass.Box.Text = "example.com";
   for (int i = 1; i < cards.Count; i++) {
    var sec = cards[i];
    ToggleSection(sec);
    Application.DoEvents();
    capture(i);
    if (HasHorizontalScrollForTest || !sec.Card.Visible || cards.Skip(1).Count(s => s.Card.Visible) != 1 ||
        sec.Card.Bottom > sec.Frame.Height || sec.Header.Bottom > sec.Card.Top ||
        sec.Frame.Top < -1 || sec.Frame.Top >= body.ClientSize.Height ||
        sec.Card.Controls.Cast<Control>().Any(c => c.Visible && (c.Right > sec.Card.Width || c.Bottom > sec.Card.Height)))
     throw new InvalidOperationException($"Beta section {i}: frame={sec.Frame.Bounds}, body={body.ClientSize}, content={sec.Card.Bounds}, horizontal={HasHorizontalScrollForTest}, display={body.DisplayRectangle}, max={body.HorizontalScroll.Maximum}, bounds={string.Join("|", cards.Select(c => c.Frame.Bounds))}");
   }
   ToggleSection(cards[5]);
   ToggleSection(cards[1]);
   if (txtBypass.Box.Text != "example.com" || Changed) throw new InvalidOperationException("Beta navigation changed settings or lost edits");
   ToggleSection(cards[1]);
   ToggleSection(cards[5]);
  }
  internal void ScrollBodyToBottomForTest() {
   if (body.VerticalScroll.Visible) {
    body.AutoScrollPosition = new Point(0, body.VerticalScroll.Maximum);
    Application.DoEvents();
   }
  }
  internal void CaptureSectionBottomForTest(int index, Action<int> capture) {
   if (index < 1 || index >= cards.Count) return;
   if (!cards[index].Header.Expanded) ToggleSection(cards[index]);
   Application.DoEvents();
   if (body.VerticalScroll.Visible) {
    int maxY = Math.Max(0, cards[index].Frame.Bottom - body.AutoScrollPosition.Y - body.ClientSize.Height + 12);
    body.AutoScrollPosition = new Point(0, maxY);
    Application.DoEvents();
   }
   capture(index);
   body.AutoScrollPosition = Point.Empty;
   Application.DoEvents();
  }
  internal void LoadSampleRoutesForCapture() {
   int sampleGen = Interlocked.Increment(ref refreshGen); // Keep the live background probe out of synthetic captures.
   cachedHygieneText = BetaText("Системный прокси", "System proxy") + ": " + BetaText("напрямую", "direct") + " · IPv6: " + BetaText("нет", "none") + " · UAC: " + BetaText("вкл.", "on") + "\nAG_LS_PROXY: " + BetaText("не задана", "not set") + " · " + BetaText("Старые политики браузеров", "Legacy browser policies") + ": 0";
   cachedTargetsText = BetaText("Проверено журналов: 2\nОбновляются сейчас: нет\nРасширения редакторов: нет\nДобавлено папок: 0", "Client log files scanned: 2\nBusy updaters: none\nEditor extensions: none\nManual folders: 0");
   cachedReportText = NormalizeReportText("AGDNS Beta Diagnostic Report (redacted)\nVersion: " + AppInfo.Version + "\nStatus: [Wait] READY_UNPROVEN");
   cachedReportGen = sampleGen;
   reportReady = true;
   cachedHygieneLoaded = true;
   lblReportStatus.ForeColor = Theme.Muted;
   lblReportStatus.Text = BetaText("Отчёт готов.", "Report ready.");
   RefreshStatusAndFastViews();
   RebuildRouteRows(new[] {
    new BetaRouteRow { Kind = BetaRouteKind.Own, Usable = false, Tier = 2 },
    new BetaRouteRow { Kind = BetaRouteKind.Direct, Usable = true, Tier = 0, LatencyMs = 42, AnswerCount = 3, RefusalCount = 0, OpenTunnels = 1 },
    new BetaRouteRow { Kind = BetaRouteKind.Fallback, Usable = true, Tier = 3, LatencyMs = 118, AnswerCount = 0, RefusalCount = 2, OpenTunnels = 0, BenchRemainingMinutes = 10 }
   });
   ReflowCards();
  }
  internal void CaptureBetaStatesForTest(Action<string> saveShot) {
   void Shot(string name) { ReflowCards(); Application.DoEvents(); saveShot(name); }
   void ScrollToShow(Control target, Control topContext = null) {
    ReflowCards();
    EnsureErrorFieldVisible(topContext ?? target, null, target);
    Application.DoEvents();
   }
   void OpenOnly(int index) {
    if (index < 1 || index >= cards.Count) return;
    if (!cards[index].Header.Expanded) ToggleSection(cards[index]);
    body.AutoScrollPosition = Point.Empty;
    Application.DoEvents();
   }
   void ResetStatus() {
    stoppedUnsavedNotice = false;
    lastSyncError = null;
    lastSyncFailedAfterSave = false;
    storedUpstreamUnreadable = false;
    cachedHasUpstream = false;
    syncing = true;
    try { tgProxy.Checked = false; tgDoor.Checked = false; } finally { syncing = false; }
    lblStatusBlocker.Text = "";
    lblStatusServices.Text = "";
    lblStatusCode.Text = "";
    lblProxyValidation.Text = "";
    lblProxyDirectNote.Text = "";
    lblDnsValidation.Text = "";
    lblDnsBlocker.Text = "";
    lblExtStatus.Text = "";
    tgProxy.Subtitle = L.T("Адрес 127.0.0.1:53129");
    tgProxy.SubtitleColor = Theme.Muted;
    tgDoor.Subtitle = BetaText($"{LoopbackRangeLabel()} → прокси", $"{LoopbackRangeLabel()} → proxy");
    tgDoor.SubtitleColor = Theme.Muted;
    tgCompactLog.Subtitle = BetaText("Без повторов в течение 30 секунд, до 64 КБ", "Skip repeats for 30 seconds, up to 64 KB");
    tgCompactLog.SubtitleColor = Theme.Muted;
    RefreshStatusAndFastViews();
   }

   for (int sec = 2; sec < cards.Count; sec++) {
    CaptureSectionBottomForTest(sec, i => saveShot("section_" + i + "_bottom"));
   }

   // Proxy states (section 1)
   OpenOnly(1);
   ResetStatus();
   syncing = true;
   try { txtUpstream.Box.Text = ""; } finally { syncing = false; }
   Shot("proxy_off");

   ResetStatus();
   syncing = true;
   try { tgProxy.Checked = true; tgDoor.Checked = false; txtUpstream.Box.Text = ""; } finally { syncing = false; }
   statusDot.DotColor = Theme.Green;
   lblStatusBanner.ForeColor = Theme.Green;
   lblStatusBanner.Text = BetaText("Бета-функции включены", "Beta features are on");
   lblStatusServices.Text = BetaText("Прокси 127.0.0.1:53129", "Proxy 127.0.0.1:53129");
   tgProxy.Subtitle = "127.0.0.1:53129 · " + BetaText("активен", "active");
   tgProxy.SubtitleColor = Theme.Green;
   lblProxyDirectNote.Text = L.T("Без внешнего прокси подключение прямое");
   ScrollToShow(btnSaveProxy, tgProxy);
   Shot("proxy_direct");

   ResetStatus();
   cachedHasUpstream = true;
   syncing = true;
   try { txtUpstream.Box.Text = "http://***@proxy.example:8080"; } finally { syncing = false; }
   lblProxyDirectNote.Text = "";
   lblProxyValidation.ForeColor = Theme.Green;
   lblProxyValidation.Text = BetaText("Прокси сохранён (учётные данные скрыты).", "Proxy saved (credentials masked).");
   ScrollToShow(lblProxyValidation, txtUpstream);
   Shot("proxy_mask");

   ResetStatus();
   storedUpstreamUnreadable = true;
   syncing = true;
   try { tgProxy.Checked = true; txtUpstream.Box.Text = ""; } finally { syncing = false; }
   RefreshStatusAndFastViews();
   statusDot.DotColor = Theme.Amber;
   lblStatusBanner.ForeColor = Theme.Amber;
   lblStatusBanner.Text = BetaText("Требуется настройка прокси", "Proxy setup required");
   tgProxy.Subtitle = BetaText("Сохранённый прокси нечитаем", "Saved proxy unreadable");
   tgProxy.SubtitleColor = Theme.Amber;
   lblProxyDirectNote.Text = L.T("Укажите прокси заново или удалите адрес");
   lblProxyValidation.ForeColor = Theme.Amber;
   lblProxyValidation.Text = BetaText("Сохранённый адрес прокси нечитаем. Укажите его заново или удалите.", "Stored proxy address cannot be read. Re-enter or clear it.");
   ScrollToShow(lblProxyValidation, txtUpstream);
   Shot("proxy_unreadable");

   ResetStatus();
   syncing = true;
   try { tgProxy.Checked = true; tgDoor.Checked = true; txtUpstream.Box.Text = ""; } finally { syncing = false; }
   lblStatusServices.Text = BetaText("Прокси 127.0.0.1:53139  ·  Порт 443", "Proxy 127.0.0.1:53139  ·  Port 443");
   tgProxy.Subtitle = "127.0.0.1:53139 · " + BetaText("активен", "active");
   tgProxy.SubtitleColor = Theme.Green;
   tgDoor.Subtitle = BetaText($"{LoopbackRangeLabel()} → прокси :53139", $"{LoopbackRangeLabel()} → proxy :53139");
   tgDoor.SubtitleColor = Theme.Green;
   lblProxyDirectNote.Text = L.T("Без внешнего прокси подключение прямое");
   ScrollToShow(btnSaveProxy, tgProxy);
   Shot("proxy_alt_port");

   ResetStatus();
   syncing = true;
   try { tgProxy.Checked = true; tgDoor.Checked = true; } finally { syncing = false; }
   statusDot.DotColor = Theme.Amber;
   lblStatusBanner.ForeColor = Theme.Amber;
   lblStatusBanner.Text = BetaText("Порт занят", "Port conflict");
   lblStatusCode.Text = BetaText("Код диагностики: ", "Diagnostic code: ") + "BIND_CONFLICT";
   lblStatusBlocker.Text = "BIND_CONFLICT: " + BetaText("127.0.0.1:53129 занят другим процессом.", "127.0.0.1:53129 is already in use by another process.");
   tgProxy.Subtitle = BetaText("Порт занят или недоступен", "Port busy or blocked");
   tgProxy.SubtitleColor = Theme.Amber;
   tgDoor.Subtitle = BetaText("Ожидает включения прокси", "Waiting for proxy to start");
   tgDoor.SubtitleColor = Theme.Amber;
   Shot("proxy_conflict");

   // Non-modal H47 dirty-draft indicator
   ResetStatus();
   txtUpstream.Box.Text = "http://127.0.0.1:8080";
   lblProxyValidation.ForeColor = Theme.Amber;
   lblProxyValidation.Text = BetaText("Есть несохранённые изменения (закрытие запросит подтверждение).", "Unsaved draft changes (closing will prompt before discarding).");
   ScrollToShow(lblProxyValidation, txtUpstream);
   Shot("dirty_draft");

   // DNS states (section 2)
   OpenOnly(2);
   ResetStatus();
   string origPool = settings.BetaCustomDnsPool, origOrd = settings.BetaDnsProviderOrder, origDis = settings.BetaDisabledDnsProviders;
   try {
    settings.BetaCustomDnsPool = "";
    settings.BetaDnsProviderOrder = "";
    settings.BetaDisabledDnsProviders = string.Join(",", ProfileCatalog.BuiltIn.Profiles.Select(p => p.Slot));
    RefreshStatusAndFastViews();
    Shot("dns_empty");

    string eightUrls = string.Join(" ", Enumerable.Range(1, 8).Select(i => $"https://dns{i}.example/dns-query"));
    settings.BetaDisabledDnsProviders = "";
    SaveDnsPoolForTest(eightUrls);
    Shot("dns_8_custom");

    string nineUrls = string.Join(" ", Enumerable.Range(1, 9).Select(i => $"https://dns{i}.example/dns-query"));
    SaveDnsPoolForTest(nineUrls);
    Shot("dns_9th_refused");

    string longBadUrl = "http://very-long-invalid-resolver-subdomain-" + new string('a', 140) + ".example/dns-query?token=redacted";
    SaveDnsPoolForTest(longBadUrl);
    Shot("dns_long_url");
   } finally {
    settings.BetaCustomDnsPool = origPool;
    settings.BetaDnsProviderOrder = origOrd;
    settings.BetaDisabledDnsProviders = origDis;
   }

   // Earlier installs states (section 3)
   OpenOnly(3);
   ResetStatus();
   lblExtStatus.ForeColor = Theme.Muted;
   lblExtStatus.Text = BetaText("Файлы прежней установки отсутствуют.", "Earlier installation files are already absent.");
   Shot("ext_empty");

   lblExtStatus.ForeColor = Theme.Green;
   lblExtStatus.Text = BetaText("Найдены файлы прежней установки (владелец: AGDNS). Можно удалить безопасно.", "Earlier installation files found (owned by AGDNS). Safe to remove.");
   Shot("ext_owned");

   lblExtStatus.ForeColor = Theme.Amber;
   lblExtStatus.Text = BetaText("Изменённые файлы сохранены: 2", "Modified files preserved: 2");
   Shot("ext_modified");

   lblExtStatus.ForeColor = Theme.Amber;
   lblExtStatus.Text = BetaText("Обнаружена чужая привязка браузера; запись сохранена без изменений.", "Foreign browser binding detected; entry retained unchanged.");
   Shot("ext_foreign");

   // Diagnostics states (section 4)
   OpenOnly(4);
   ResetStatus();
   cachedHygieneLoaded = true;
   syncing = true;
   try { tgLogs.Checked = false; tgCompactLog.Checked = true; } finally { syncing = false; }
   settings.BetaClientLogDiagnostics = false;
   cachedTargetsText = BetaText("Поиск ошибок выключен\nОбновляются сейчас: нет\nРасширения редакторов: нет\nДобавлено папок: 0", "Log analyzer disabled\nBusy updaters: none\nEditor extensions: none\nManual folders: 0");
   RefreshStatusAndFastViews();
   Shot("diag_off");

   syncing = true;
   try { tgLogs.Checked = true; } finally { syncing = false; }
   settings.BetaClientLogDiagnostics = true;
   cachedTargetsText = BetaText("Проверено журналов: 0\nОбновляются сейчас: нет\nРасширения редакторов: нет\nДобавлено папок: 0", "Client log files scanned: 0\nBusy updaters: none\nEditor extensions: none\nManual folders: 0");
   RefreshStatusAndFastViews();
   Shot("diag_no_logs");

   string errFmt = BetaReportBuilder.FormatLogWriteError("IOException", L.En);
   tgCompactLog.Subtitle = BetaText("Ошибка записи журнала: ", "Log write error: ") + errFmt;
   tgCompactLog.SubtitleColor = Theme.Amber;
   lblTargets.Text = cachedTargetsText + "\n" + BetaText("Журнал AGDNS (в памяти): ", "AGDNS log (in memory only): ") + errFmt;
   ScrollToShow(lblTargets, tgCompactLog);
   Shot("diag_write_error");

   tgCompactLog.Subtitle = BetaText("Без повторов в течение 30 секунд, до 64 КБ", "Skip repeats for 30 seconds, up to 64 KB");
   tgCompactLog.SubtitleColor = Theme.Muted;
   lblTargets.Text = cachedTargetsText + "\n" + BetaText("Изменились файлы: agy.exe, language_server.exe", "Changed files: agy.exe, language_server.exe");
   ScrollToShow(lblTargets, tgCompactLog);
   Shot("diag_build_changed");

   // Support states (section 5)
   OpenOnly(5);
   ResetStatus();
   txtReport.Text = "";
   btnCopyRep.Enabled = false;
   btnSaveRep.Enabled = false;
   lblReportStatus.ForeColor = Theme.Muted;
   lblReportStatus.Text = BetaText("Отчёт ещё не собран.", "Report is not built yet.");
   ScrollToShow(lblReportStatus, reportFrame);
   Shot("support_empty");

   lblReportStatus.ForeColor = Theme.Muted;
   lblReportStatus.Text = BetaText("Собираю отчёт…", "Building report…");
   ScrollToShow(lblReportStatus, reportFrame);
   Shot("support_waiting");

   lblReportStatus.ForeColor = Theme.Red;
   lblReportStatus.Text = BetaText("Не удалось обновить отчёт. Повторите попытку", "Report refresh failed. Try again") + " · IOException";
   ScrollToShow(lblReportStatus, reportFrame);
   Shot("support_error");

   txtReport.Text = NormalizeReportText("AGDNS Beta Diagnostic Report (redacted)\nVersion: " + AppInfo.Version + "\nStatus: [Wait] READY_UNPROVEN\nBetaLogWriteError: none");
   btnCopyRep.Enabled = true;
   btnSaveRep.Enabled = true;
   lblReportStatus.ForeColor = Theme.Muted;
   lblReportStatus.Text = BetaText("Отчёт готов.", "Report ready.");
   ScrollToShow(lblReportStatus, reportFrame);
   Shot("support_ready");
   CaptureCleanDrafts();
   ResetStatus();
  }
#endif
 }
}
