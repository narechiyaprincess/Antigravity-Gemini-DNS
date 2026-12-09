using System;
using System.Drawing;
using System.Globalization;
using System.Windows.Forms;

namespace AntigravityGeminiDns {
  internal sealed class UpdateDetailsDialog:CompactDialog {
    readonly UpdateCheckResult release;
    readonly bool isActionableUpdate;
    readonly bool canInstall;
    readonly RoundPanel headerCard,notesCard;
    readonly Label titleLbl,metaLbl,shaBadge,noticeLbl;
    readonly RichTextBox notesBox;
    readonly DarkVScrollBar notesScroll;
    readonly PillButton closeBtn,githubBtn,installBtn;

    public UpdateDetailsDialog(UpdateCheckResult result,bool allowInstall) {
      release=result??new UpdateCheckResult{CurrentVersion=AppInfo.Version};
      isActionableUpdate=release.State==UpdateState.UpdateAvailable;
      canInstall=allowInstall&&isActionableUpdate&&release.CanSelfUpdate;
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
        :(!string.IsNullOrWhiteSpace(release.LatestVersion)?L.T("Версия")+" "+release.LatestVersion:L.T("Обновление"));
      titleLbl=new Label{Text=relTitle,UseMnemonic=false,Font=Theme.F(10.5f,true),ForeColor=Theme.Text,BackColor=Color.Transparent,AutoEllipsis=true};
      metaLbl=new Label{Text=BuildMetaLine(release),UseMnemonic=false,Font=Theme.F(8f),ForeColor=Theme.Muted,BackColor=Color.Transparent,AutoEllipsis=true};
      bool hasSha=!string.IsNullOrWhiteSpace(release.AssetDigestSha256)||!string.IsNullOrWhiteSpace(release.ChecksumAssetUrl);
      shaBadge=new Label{
        Text=hasSha?"SHA-256 ✓":L.T("Без SHA-256"),
        UseMnemonic=false,
        Font=Theme.F(7.75f,true),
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
        Font=Theme.F(8.5f),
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
        Font=Theme.F(8f),
        ForeColor=Theme.Amber,
        BackColor=Color.Transparent,
        Visible=isActionableUpdate&&!release.CanSelfUpdate
      };
      Controls.Add(noticeLbl);

      closeBtn=new PillButton{Text=L.En?"Close":"Закрыть",Fill=Theme.Raised,ForeColor=Theme.Text,Font=Theme.F(9f,true)};
      closeBtn.Click+=(_,__)=>{DialogResult=DialogResult.Cancel;Close();};
      githubBtn=new PillButton{Text="GitHub ↗",Fill=Theme.Raised,ForeColor=Theme.Text,Font=Theme.F(9f,true)};
      githubBtn.Click+=(_,__)=>{
        string url=UpdateChecker.SafeReleaseUrl(release.ReleaseUrl);
        if(!string.IsNullOrWhiteSpace(url)){
          try{System.Diagnostics.Process.Start(new System.Diagnostics.ProcessStartInfo(url){UseShellExecute=true});}catch{}
        }
      };
      installBtn=new PillButton{
        Text=L.T("Установить"),
        Fill=Theme.GreenSolid,
        ForeColor=Theme.ActionOn,
        Font=Theme.F(9f,true),
        Visible=isActionableUpdate&&release.CanSelfUpdate,
        Enabled=canInstall
      };
      installBtn.Click+=(_,__)=>{DialogResult=DialogResult.Yes;Close();};

      Controls.Add(closeBtn);
      Controls.Add(githubBtn);
      Controls.Add(installBtn);

      LayoutContents();
    }

    void RenderNotes() {
      var blocks=ReleaseNotesFormatter.Parse(release.ReleaseNotes);
      ReleaseNotesFormatter.RenderToRichTextBox(notesBox,blocks,8.5f);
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

    void LayoutContents() {
      if(headerCard==null)return;
      float k=Theme.ScaleOf(this);
      int R(int v)=>(int)Math.Round(v*k);
      int pad=R(16),gap=R(10),top=R(ChromeH+12),w=Math.Max(1,ClientSize.Width-2*pad);

      int hdrH=R(60);
      headerCard.SetBounds(pad,top,w,hdrH);
      int inPad=R(12),shaW=shaBadge.Visible?R(84):0;
      titleLbl.SetBounds(inPad,R(8),Math.Max(1,w-2*inPad-(shaW>0?shaW+R(6):0)),R(23));
      if(shaBadge.Visible)shaBadge.SetBounds(w-inPad-shaW,R(9),shaW,R(20));
      metaLbl.SetBounds(inPad,R(33),Math.Max(1,w-2*inPad),R(18));

      int btnH=R(34),btnY=ClientSize.Height-pad-btnH;
      int btnGap=R(8);
      if(installBtn.Visible) {
        int bw=Math.Max(R(70),(w-2*btnGap)/3);
        closeBtn.SetBounds(pad,btnY,bw,btnH);
        githubBtn.SetBounds(pad+bw+btnGap,btnY,bw,btnH);
        installBtn.SetBounds(pad+2*(bw+btnGap),btnY,Math.Max(bw,w-2*(bw+btnGap)),btnH);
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
      string ver=r.State==UpdateState.UpdateAvailable?(cur+" → "+lat):("v"+lat);
      string date="";
      if(!string.IsNullOrWhiteSpace(r.PublishedUtc)&&DateTime.TryParse(r.PublishedUtc,CultureInfo.InvariantCulture,DateTimeStyles.RoundtripKind,out DateTime dt)) {
        date=" · "+dt.ToLocalTime().ToString("d",CultureInfo.CurrentCulture);
      }
      string size="";
      if(r.AssetSize>0) {
        double mb=r.AssetSize/(1024.0*1024.0);
        size=" · "+mb.ToString("0.0",CultureInfo.InvariantCulture)+(L.En?" MB":" МБ");
      }
      return ver+date+size;
    }
  }
}
