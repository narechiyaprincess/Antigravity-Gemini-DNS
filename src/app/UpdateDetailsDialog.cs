using System;
using System.Drawing;
using System.Globalization;
using System.Windows.Forms;

namespace AGDNS {
  internal sealed class UpdateDetailsDialog:CompactDialog {
    readonly UpdateCheckResult release;
    readonly bool isActionableUpdate;
    readonly bool isSwitchToStable;
    readonly bool canInstall;
    readonly RoundPanel headerCard,notesCard;
    readonly Label titleLbl,metaLbl,shaBadge,noticeLbl;
    readonly RichTextBox notesBox;
    readonly DarkVScrollBar notesScroll;
    readonly PillButton closeBtn,githubBtn,installBtn;
    readonly ToolTip tip;
    bool disabledInstallTipShown;

    public UpdateDetailsDialog(UpdateCheckResult result,bool allowInstall) {
      release=result??new UpdateCheckResult{CurrentVersion=AppInfo.Version};
      isSwitchToStable=release.CanSwitchToStable;
      isActionableUpdate=release.State==UpdateState.UpdateAvailable||isSwitchToStable;
      canInstall=allowInstall&&isActionableUpdate&&(release.CanSelfUpdate||isSwitchToStable);
      Text=L.T("Сведения об обновлении");
      FormBorderStyle=FormBorderStyle.None;
      BackColor=Theme.Bg;
      ForeColor=Theme.Text;
      ShowInTaskbar=false;
      MaximizeBox=false;
      MinimizeBox=false;
      AutoScaleMode=AutoScaleMode.Dpi;
      AutoScaleDimensions=new SizeF(96,96);
      StartPosition=FormStartPosition.CenterParent;
      float k=Theme.ScaleOf(this);
      ClientSize=new Size((int)Math.Round(444*k),(int)Math.Round(512*k));
      BuildDialogChrome();

      headerCard=new RoundPanel{Fill=Theme.Card,GradientTop=Theme.CardTop,Border=Theme.Divider,Radius=Theme.SurfaceRadius};
      string relTitle=!string.IsNullOrWhiteSpace(release.ReleaseName)
        ?release.ReleaseName.Trim()
        :(!string.IsNullOrWhiteSpace(release.LatestVersion)?(release.IsBeta?L.F("Доступна бета {0}",release.LatestVersion):L.T("Версия")+" "+release.LatestVersion):L.T("Обновление"));
      titleLbl=new Label{Text=relTitle,UseMnemonic=false,Font=Theme.F(10.5f,true),ForeColor=Theme.Text,BackColor=Color.Transparent,AutoEllipsis=true};
      metaLbl=new Label{Text=BuildMetaLine(release),UseMnemonic=false,Font=Theme.FontMeta(),ForeColor=Theme.Muted,BackColor=Color.Transparent,AutoEllipsis=true};
      bool hasSha=!string.IsNullOrWhiteSpace(release.AssetDigestSha256)||!string.IsNullOrWhiteSpace(release.ChecksumAssetUrl);
      shaBadge=new Label{
        Text=hasSha?"SHA-256 ✓":L.T("Без SHA-256"),
        UseMnemonic=false,
        Font=Theme.FontMeta(true),
        ForeColor=hasSha?Theme.Green:Theme.Amber,
        BackColor=Color.Transparent,
        TextAlign=ContentAlignment.MiddleRight,
        Visible=isActionableUpdate
      };
      headerCard.Controls.Add(titleLbl);
      headerCard.Controls.Add(metaLbl);
      headerCard.Controls.Add(shaBadge);
      Controls.Add(headerCard);

      notesCard=new RoundPanel{Fill=Theme.Field,Border=Theme.Divider,Radius=Theme.RadiusMd};
      notesBox=new RichTextBox{
        Multiline=true,
        ReadOnly=true,
        BorderStyle=BorderStyle.None,
        ScrollBars=RichTextBoxScrollBars.None,
        DetectUrls=false,
        BackColor=Theme.Field,
        ForeColor=Theme.LogText,
        Font=Theme.FontSupport(),
        WordWrap=true
      };
      notesScroll=DarkVScrollBar.Attach(notesBox);
      notesScroll.SmoothPixelScroll=true;
      notesScroll.WheelPixelsPerNotch=26f;
      notesScroll.VisibleChanged+=(_,__)=>LayoutNotesInner();
      notesBox.HandleCreated+=(_,__)=>{
        Theme.AttachDarkEditMenu(notesBox,true);
        RenderNotes();
        notesScroll.ScrollToTop();
      };
      notesBox.Resize+=(_,__)=>notesScroll.SyncFromTarget();
      notesCard.Controls.Add(notesBox);
      notesCard.Controls.Add(notesScroll);
      RenderNotes();
      Controls.Add(notesCard);

      noticeLbl=new Label{
        Text=L.T("Автоматическая установка недоступна для этого релиза — скачайте архив на GitHub."),
        UseMnemonic=false,
        Font=Theme.FontMeta(),
        ForeColor=Theme.Amber,
        BackColor=Color.Transparent,
        Visible=isActionableUpdate&&!release.CanSelfUpdate&&!isSwitchToStable
      };
      Controls.Add(noticeLbl);

      closeBtn=new PillButton{Text=L.En?"Close":"Закрыть",Fill=Theme.Raised,ForeColor=Theme.Text,Font=Theme.FontBody(true)};
      closeBtn.Click+=(_,__)=>{DialogResult=DialogResult.Cancel;Close();};
      githubBtn=new PillButton{Text="GitHub ↗",Fill=Theme.Raised,ForeColor=Theme.Muted,Font=Theme.FontSupport()};
      githubBtn.Click+=(_,__)=>{
        string url=UpdateChecker.SafeReleaseUrl(release.ReleaseUrl,release.Channel);
        if(!string.IsNullOrWhiteSpace(url)){
          try{System.Diagnostics.Process.Start(new System.Diagnostics.ProcessStartInfo(url){UseShellExecute=true});}catch{}
        }
      };
      installBtn=new PillButton{
        Text=isSwitchToStable?L.T("Перейти на стабильную"):L.T("Скачать и установить"),
        Icon=IconKind.Download,
        Fill=isSwitchToStable?Theme.Accent:Theme.GreenSolid,
        ForeColor=Theme.ActionOn,
        Font=Theme.FontBody(true),
        Visible=isActionableUpdate&&(release.CanSelfUpdate||isSwitchToStable),
        Enabled=canInstall
      };
      installBtn.Click+=(_,__)=>{DialogResult=DialogResult.Yes;Close();};
      tip=Theme.CreateToolTip(5000);
      tip.ShowAlways=true;
      if(installBtn.Visible&&!installBtn.Enabled)
        tip.SetToolTip(installBtn,L.T("Обновление недоступно во время активной операции или при необходимости восстановления."));

      Controls.Add(closeBtn);
      Controls.Add(githubBtn);
      Controls.Add(installBtn);

      CaptureDialogFonts(this,notesBox);
      LayoutContents();
    }

    float lastRenderedScale;
    void RenderNotes() {
      float scale=Theme.ScaleOf(this);
      lastRenderedScale=scale;
      var blocks=ReleaseNotesFormatter.Parse(release.ReleaseNotes);
      ReleaseNotesFormatter.RenderToRichTextBox(notesBox,blocks,8.5f,scale:scale);
      notesScroll?.ScrollToTop();
    }

    void LayoutNotesInner() {
      if(notesCard==null||notesBox==null||notesScroll==null)return;
      float k=Theme.ScaleOf(this);
      int padX=(int)Math.Round(10*k),padY=(int)Math.Round(9*k);
      int sbW=notesScroll.Visible?(int)Math.Round(10*k):0;
      int sbGap=notesScroll.Visible?(int)Math.Round(4*k):0;
      notesBox.SetBounds(padX,padY,Math.Max(1,notesCard.Width-2*padX-sbW-sbGap),Math.Max(1,notesCard.Height-2*padY));
      notesScroll.SetBounds(Math.Max(0,notesCard.Width-padX-sbW),padY,Math.Max(1,sbW),Math.Max(1,notesCard.Height-2*padY));
    }

    protected override void OnShown(EventArgs e) {
      base.OnShown(e);
      LayoutContents();
    }

    protected override void OnDpiChanged(DpiChangedEventArgs e) {
      base.OnDpiChanged(e);
      LayoutContents();
    }

    protected override void OnResize(EventArgs e) {
      base.OnResize(e);
      LayoutContents();
    }

    protected override void OnMouseMove(MouseEventArgs e) {
      base.OnMouseMove(e);
      // Win32 routes WM_MOUSEMOVE over disabled child controls to the parent form.
      bool overDisabled=installBtn!=null&&installBtn.Visible&&!installBtn.Enabled&&installBtn.Bounds.Contains(e.Location);
      if(overDisabled&&!disabledInstallTipShown){
        disabledInstallTipShown=true;
        int tipOffsetY=(int)Math.Round(28*Theme.ScaleOf(this));
        tip?.Show(L.T("Обновление недоступно во время активной операции или при необходимости восстановления."),this,installBtn.Left,Math.Max(0,installBtn.Top-tipOffsetY),5000);
      }else if(!overDisabled&&disabledInstallTipShown){
        disabledInstallTipShown=false;
        tip?.Hide(this);
      }
    }

    protected override void OnMouseLeave(EventArgs e) {
      base.OnMouseLeave(e);
      if(disabledInstallTipShown){disabledInstallTipShown=false;tip?.Hide(this);}
    }

    protected override void Dispose(bool disposing) {
      if(disposing)tip?.Dispose();
      base.Dispose(disposing);
    }

    void LayoutContents() {
      if(headerCard==null)return;
      float k=Theme.ScaleOf(this);
      int R(int v)=>(int)Math.Round(v*k);
      ScaleDialogFonts(k);
      if(notesBox!=null&&notesBox.IsHandleCreated&&Math.Abs(k-lastRenderedScale)>0.001f)RenderNotes();
      int pad=R(16),gap=R(10),top=R(ChromeH+12),w=Math.Max(1,ClientSize.Width-2*pad);

      int hdrH=R(60);
      headerCard.SetBounds(pad,top,w,hdrH);
      int inPad=R(12);
      int shaW=0;
      if(shaBadge.Visible){
        int measuredSha=TextRenderer.MeasureText(shaBadge.Text??"",shaBadge.Font,Size.Empty,TextFormatFlags.SingleLine|TextFormatFlags.NoPadding).Width+R(8);
        shaW=Math.Min(Math.Max(R(70),measuredSha),Math.Max(R(70),(w-2*inPad)/2));
      }
      titleLbl.SetBounds(inPad,R(8),Math.Max(1,w-2*inPad-(shaW>0?shaW+R(6):0)),R(23));
      if(shaBadge.Visible)shaBadge.SetBounds(w-inPad-shaW,R(9),shaW,R(20));
      metaLbl.SetBounds(inPad,R(33),Math.Max(1,w-2*inPad),R(18));

      int btnH=R(34),btnY=ClientSize.Height-pad-btnH;
      int btnGap=R(8);
      if(installBtn.Visible) {
        int closeW=Math.Max(R(76),closeBtn.CompactWidth());
        int ghW=Math.Max(R(76),githubBtn.CompactWidth());
        int instW=Math.Max(R(140),w-closeW-ghW-2*btnGap);
        if(closeW+ghW+instW+2*btnGap>w){
          int bw=Math.Max(R(68),(w-2*btnGap)/4);
          closeW=bw;ghW=bw;instW=Math.Max(bw,w-2*bw-2*btnGap);
        }
        closeBtn.SetBounds(pad,btnY,closeW,btnH);
        githubBtn.SetBounds(pad+closeW+btnGap,btnY,ghW,btnH);
        installBtn.SetBounds(pad+closeW+ghW+2*btnGap,btnY,instW,btnH);
      } else {
        int bw=Math.Max(R(80),(w-btnGap)/2);
        closeBtn.SetBounds(pad,btnY,bw,btnH);
        githubBtn.SetBounds(pad+bw+btnGap,btnY,Math.Max(bw,w-bw-btnGap),btnH);
      }

      int noticeTop=btnY-gap;
      if(noticeLbl.Visible) {
        int measuredNotice=TextRenderer.MeasureText(noticeLbl.Text??"",noticeLbl.Font,new Size(Math.Max(40,w),int.MaxValue/4),TextFormatFlags.WordBreak|TextFormatFlags.NoPrefix).Height;
        int nh=Math.Max(R(30),measuredNotice+R(4));
        noticeTop=btnY-nh-R(6);
        noticeLbl.SetBounds(pad,noticeTop,w,nh);
        noticeTop-=R(6);
      }

      int notesTop=headerCard.Bottom+gap;
      int notesH=Math.Max(R(80),noticeTop-notesTop);
      notesCard.SetBounds(pad,notesTop,w,notesH);
      LayoutNotesInner();
      notesScroll.SyncFromTarget();
    }

    internal static string BuildMetaLine(UpdateCheckResult r) {
      string cur=string.IsNullOrWhiteSpace(r.CurrentVersion)?AppInfo.Version:r.CurrentVersion;
      string lat=string.IsNullOrWhiteSpace(r.LatestVersion)?"?":r.LatestVersion;
      string ver=(r.State==UpdateState.UpdateAvailable||r.CanSwitchToStable)?(cur+" → "+lat):("v"+lat);
      string ch=r.IsBeta?(" · "+L.T("Бета")):"";
      string date="";
      if(!string.IsNullOrWhiteSpace(r.PublishedUtc)&&DateTime.TryParse(r.PublishedUtc,CultureInfo.InvariantCulture,DateTimeStyles.RoundtripKind,out DateTime dt)) {
        date=" · "+dt.ToLocalTime().ToString(L.En?"yyyy-MM-dd":"dd.MM.yyyy",CultureInfo.InvariantCulture);
      }
      string size="";
      if(r.AssetSize>0) {
        double mb=r.AssetSize/(1024.0*1024.0);
        size=" · "+mb.ToString("0.0",CultureInfo.InvariantCulture)+(L.En?" MB":" МБ");
      }
      return ver+ch+date+size;
    }

#if TESTS
    internal bool IsActionableUpdateForTest=>isActionableUpdate;
    internal bool CanInstallForTest=>canInstall;
    internal bool ShaBadgeVisibleForTest=>shaBadge.Visible;
    internal bool NoticeVisibleForTest=>noticeLbl.Visible;
    internal bool InstallButtonVisibleForTest=>installBtn.Visible;
    internal bool InstallButtonEnabledForTest=>installBtn.Enabled;
    internal string InstallButtonTextForTest=>installBtn.Text;
    internal static int TooltipOffsetYForScaleTest(float scale)=>(int)Math.Round(28*scale);
#endif
  }
}
