using System;
using System.Drawing;
using System.Drawing.Drawing2D;
using System.Runtime.InteropServices;
using System.Threading;
using System.Threading.Tasks;
using System.Windows.Forms;

namespace AGDNS {
 public sealed partial class MainForm {
  internal enum HeroTone{Idle,Busy,Applied,Verified,Warning,Error}

  sealed class BridgeHeroPage:Panel{
   Rectangle heroRect,scopeCapRect;HeroTone tone=HeroTone.Idle;string scopeCapText="";
   readonly ColorAnim accentA;
   bool breathing,windowActive=true;
   long lastBreathTick;
   public BridgeHeroPage(){
    SetStyle(ControlStyles.AllPaintingInWmPaint|ControlStyles.OptimizedDoubleBuffer|ControlStyles.ResizeRedraw,true);
    accentA=new ColorAnim(this,Theme.BorderStrong,240);
    Motion.Changed+=OnMotionChanged;
   }
   protected override void Dispose(bool disposing){if(disposing)Motion.Changed-=OnMotionChanged;base.Dispose(disposing);}
   void OnMotionChanged(bool _)=>SyncBreathing();
   internal void SetWindowActive(bool active){if(windowActive!=active){windowActive=active;SyncBreathing();}}
   static Color AccentFor(HeroTone t)=>t switch{
    HeroTone.Verified=>Theme.Green,
    HeroTone.Applied=>Theme.AccentHover,
    HeroTone.Busy=>Theme.Accent,
    HeroTone.Warning=>Theme.Amber,
    HeroTone.Error=>Theme.Red,
    _=>Theme.BorderStrong
   };
   // Pause continuous ambient Verified breathing when the window is deactivated/hidden/minimized;
   // Busy stays active while visible so in-progress operations remain visibly responsive.
   bool ShouldBreathe=>Motion.Enabled&&Visible&&(tone==HeroTone.Busy||(tone==HeroTone.Verified&&windowActive))&&FindForm()?.Visible!=false&&FindForm()?.WindowState!=FormWindowState.Minimized;
   void SyncBreathing(){
    if(ShouldBreathe&&!breathing){
     breathing=true;lastBreathTick=0;
     Motion.Run(()=>{
      if(IsDisposed||!ShouldBreathe){breathing=false;if(!IsDisposed)Invalidate(heroRect);return false;}
      long now=System.Diagnostics.Stopwatch.GetTimestamp();
      long intervalMs=tone==HeroTone.Busy?33L:60L;
      if(lastBreathTick==0||(now-lastBreathTick)*1000L>=intervalMs*System.Diagnostics.Stopwatch.Frequency){
       lastBreathTick=now;
       Invalidate(heroRect);
      }
      return true;
     });
    }else if(!ShouldBreathe&&breathing){breathing=false;Invalidate(heroRect);}
   }
   protected override void OnVisibleChanged(EventArgs e){base.OnVisibleChanged(e);SyncBreathing();}
   public void SetHero(Rectangle rect,HeroTone newTone,Rectangle? scopeRect=null,string scopeText=null){
    bool changed=heroRect!=rect||tone!=newTone||(scopeRect.HasValue&&scopeCapRect!=scopeRect.Value)||(scopeText!=null&&scopeCapText!=scopeText);
    heroRect=rect;tone=newTone;
    if(scopeRect.HasValue)scopeCapRect=scopeRect.Value;
    if(scopeText!=null)scopeCapText=scopeText;
    accentA.To(AccentFor(newTone));
    SyncBreathing();
    if(changed)Invalidate();
   }
   protected override void OnPaintBackground(PaintEventArgs e){
    if(IsDisposed||ClientSize.Width<=0||ClientSize.Height<=0||e?.Graphics==null)return;
    var g=e.Graphics;
    try{g.Clear(BackColor);}catch(Exception ex) when(ex is ExternalException||ex is ArgumentException){return;}
    float k=Theme.ScaleOf(this);
    if(!float.IsFinite(k)||k<=0)return;
    if(heroRect.Width>=20&&heroRect.Height>=20){
     Color accent=accentA.Value;
     float rad=Theme.SurfaceRadius*k;
     var rf=new RectangleF(heroRect.X,heroRect.Y,heroRect.Width-1,heroRect.Height-1);
     if(rf.Width>=4&&rf.Height>=4){
      GraphicsState saved=null;
      try{
       saved=g.Save();
       g.SmoothingMode=SmoothingMode.AntiAlias;
       using(var cardPath=Theme.Round(rf,rad)){
        Color topFill=tone==HeroTone.Idle?Theme.Mix(Theme.Card,Theme.Raised,.22f):Theme.Mix(Theme.Card,accent,tone==HeroTone.Verified?.10f:.075f);
        Color botFill=Theme.Mix(Theme.Bg,Theme.Card,.68f);
        Theme.FillGradientCard(g,cardPath,rf,topFill,botFill);
        g.SetClip(cardPath,CombineMode.Intersect);
        float breath=breathing?.5f+.5f*(float)Math.Sin(System.Diagnostics.Stopwatch.GetTimestamp()*Math.PI*2/System.Diagnostics.Stopwatch.Frequency/2.6):0.5f;
        float auroraIntensity=tone==HeroTone.Idle?0.10f:tone==HeroTone.Verified?(0.18f+0.06f*breath):tone==HeroTone.Busy?(0.14f+0.06f*breath):0.14f;
        Theme.DrawAuroraBackdrop(g,rf,accent,auroraIntensity,0.5f,0.05f);
        // Subtle flowing aurora ribbon across the upper hero backdrop
        float wy=rf.Y+rf.Height*.23f,amp=18f*k;
        int waveAlpha=tone==HeroTone.Idle?20:tone==HeroTone.Verified?(int)(42+14*breath):34;
        var waveBounds=new RectangleF(rf.X,wy-amp*1.2f,rf.Width,amp*3.4f);
        if(waveBounds.Width>1&&waveBounds.Height>1){
         using(var w1=new GraphicsPath()){
          w1.AddBezier(rf.X-12*k,wy+amp*.65f,rf.X+rf.Width*.28f,wy-amp*1.05f,rf.X+rf.Width*.68f,wy+amp*1.10f,rf.Right+12*k,wy-amp*.45f);
          w1.AddLine(rf.Right+12*k,wy-amp*.45f,rf.Right+12*k,wy+amp*.6f);
          w1.AddBezier(rf.Right+12*k,wy+amp*.6f,rf.X+rf.Width*.66f,wy+amp*1.85f,rf.X+rf.Width*.30f,wy-amp*.10f,rf.X-12*k,wy+amp*1.45f);
          w1.CloseFigure();
          using(var wb=new LinearGradientBrush(waveBounds,Color.FromArgb(0,accent),Color.FromArgb(waveAlpha,accent),LinearGradientMode.Horizontal)){
           var blend=new ColorBlend(4){
            Colors=new[]{Color.FromArgb(0,accent),Color.FromArgb(waveAlpha,accent),Color.FromArgb((int)(waveAlpha*.75f),accent),Color.FromArgb(0,accent)},
            Positions=new[]{0f,.32f,.68f,1f}
           };
           wb.InterpolationColors=blend;
           g.FillPath(wb,w1);
          }
         }
        }
        using(var w2=new GraphicsPath()){
         w2.AddBezier(rf.X-10*k,wy+amp*.15f,rf.X+rf.Width*.34f,wy+amp*1.25f,rf.X+rf.Width*.72f,wy-amp*.85f,rf.Right+10*k,wy+amp*.35f);
         using(var wp=new Pen(Color.FromArgb(tone==HeroTone.Idle?18:36,Theme.Mix(accent,Color.White,.25f)),1.1f*k))g.DrawPath(wp,w2);
        }
        if(tone==HeroTone.Verified){
         using(var glowPen=new Pen(Color.FromArgb((int)(32+20*breath),Theme.Green),2.5f*k))g.DrawPath(glowPen,cardPath);
        }
        g.ResetClip();
        Color borderCol=tone==HeroTone.Idle?Theme.Line:Theme.Mix(Theme.Line,accent,tone==HeroTone.Verified?.52f:.34f);
        using(var pen=new Pen(borderCol,1f))g.DrawPath(pen,cardPath);
       }
      }catch(Exception ex) when(ex is ExternalException||ex is ArgumentException){
       // Transient GDI+ failure during RDP/Secure Desktop/resize transitions.
      }finally{
       if(saved!=null)try{g.Restore(saved);}catch{}
      }
     }
    }
    if(scopeCapRect.Width>40&&!string.IsNullOrEmpty(scopeCapText)){
     try{
      var cf=Theme.CachedPaintFont(Theme.MetaPt,k);
      int tw=TextRenderer.MeasureText(g,scopeCapText,cf,Size.Empty,TextFormatFlags.NoPadding|TextFormatFlags.SingleLine).Width;
      float cx=scopeCapRect.X+scopeCapRect.Width/2f,cy=scopeCapRect.Y+scopeCapRect.Height/2f,gap=10*k;
      float leftEnd=cx-tw/2f-gap,rightStart=cx+tw/2f+gap;
      if(leftEnd>scopeCapRect.X+8*k&&rightStart<scopeCapRect.Right-8*k){
       var lr=new RectangleF(scopeCapRect.X,cy-1f,leftEnd-scopeCapRect.X,2f);
       var rr=new RectangleF(rightStart,cy-1f,scopeCapRect.Right-rightStart,2f);
       if(lr.Width>1&&lr.Height>0){
        using(var lb=new LinearGradientBrush(lr,Color.FromArgb(0,Theme.Divider),Theme.Divider,LinearGradientMode.Horizontal))
        using(var lp=new Pen(lb,1f))g.DrawLine(lp,lr.Left,cy,lr.Right,cy);
       }
       if(rr.Width>1&&rr.Height>0){
        using(var rb=new LinearGradientBrush(rr,Theme.Divider,Color.FromArgb(0,Theme.Divider),LinearGradientMode.Horizontal))
        using(var rp=new Pen(rb,1f))g.DrawLine(rp,rr.Left,cy,rr.Right,cy);
       }
      }
     }catch(Exception ex) when(ex is ExternalException||ex is ArgumentException){}
    }
   }
  }

  sealed class BridgeFonts:IDisposable{
   internal readonly float Scale;
   internal readonly Font Title,CompactTitle,Primary,Secondary,Offer;
   internal readonly Font[] Context;
   internal BridgeFonts(float scale){
    Scale=scale;
    Title=Theme.PaintFont(13.5f,scale,true);CompactTitle=Theme.PaintFont(Theme.PageTitlePt,scale,true);
    Primary=Theme.PaintFont(Theme.ActionPt,scale,true);Secondary=Theme.PaintFont(Theme.RowTitlePt,scale,true);Offer=Theme.PaintFont(9.75f,scale,true);
    Context=new[]{Theme.PaintFont(Theme.SupportPt,scale),Theme.PaintFont(Theme.MetaPt,scale)};
   }
   public void Dispose(){
    Title.Dispose();CompactTitle.Dispose();Primary.Dispose();Secondary.Dispose();Offer.Dispose();
    foreach(var font in Context)font.Dispose();
   }
  }
  BridgeFonts serviceFonts;
  void FitServiceTypography(bool secondaryAction){
   float scale=LayoutScale;
   var previous=serviceFonts;
   if(serviceFonts==null||scale!=serviceFonts.Scale)serviceFonts=new BridgeFonts(scale);
   statusLabel.Font=TextRenderer.MeasureText(statusLabel.Text,serviceFonts.Title).Width>statusLabel.Width?serviceFonts.CompactTitle:serviceFonts.Title;
   int maxSubH=(int)Math.Round(52*scale);
   foreach(var font in serviceFonts.Context){
    subLabel.Font=font;
    if(ContextTextHeight()<=maxSubH)break;
   }
   bridge.Font=secondaryAction?serviceFonts.Secondary:serviceFonts.Primary;
   fixBtn.Font=serviceFonts.Primary;
   altBtn.Font=serviceFonts.Offer;
   if(previous!=serviceFonts)previous?.Dispose();
  }
  int ContextTextHeight()=>subLabel.GetPreferredSize(new Size(Math.Max(1,subLabel.Width),0)).Height;
  internal readonly struct BridgeLayoutInfo{
   public readonly bool SubVisible;public readonly int SubY,SubH,MainY,HeroBottom,ScopeCapY,ScopeY,ProfileY,ProfileH,SecondY;
   public BridgeLayoutInfo(bool subVis,int subY,int subH,int mainY,int heroBottom,int scopeCapY,int scopeY,int profileY,int profileH,int secondY){
    SubVisible=subVis;SubY=subY;SubH=subH;MainY=mainY;HeroBottom=heroBottom;ScopeCapY=scopeCapY;ScopeY=scopeY;ProfileY=profileY;ProfileH=profileH;SecondY=secondY;
   }
  }
  internal BridgeLayoutInfo ComputeBridgeLayout()=>ComputeBridgeLayout(null);
  internal BridgeLayoutInfo ComputeBridgeLayout(int? availWidthPx){
   bool hasSub=!string.IsNullOrWhiteSpace(subLabel.Text);
   const int minSubH=18;
   int subY=104,subH=minSubH;
   if(hasSub){
    float sc=Math.Max(1f,LayoutScale);
    int maxW=availWidthPx.HasValue?Math.Max(1,availWidthPx.Value-(int)Math.Round(48*sc)):(subLabel.Width>0?subLabel.Width:(int)Math.Round((W-48)*sc));
    int measuredPx=Math.Max(subLabel.Font.Height,subLabel.GetPreferredSize(new Size(Math.Max(1,maxW),0)).Height);
    subH=Math.Max(minSubH,Math.Min(110,(int)Math.Ceiling(measuredPx/sc)+2));
   }
   float scNow=Math.Max(1f,LayoutScale);
   int pageH=PageBottom+HeaderH;
   if(pages[TabBridge]!=null&&pages[TabBridge].ClientSize.Height>0){
    int actualH=(int)Math.Round(pages[TabBridge].ClientSize.Height/scNow);
    if(actualH>=240)pageH=actualH;
   }
   bool compactSub=hasSub&&subH>26;
   bool tightHeight=pageH<460;
   int mainY=subY+subH+(compactSub?6:10);
   int heroBottom=mainY+MainH+(compactSub?10:14);
   int heroToScope=compactSub?8:12;
   int scopeToProfile=compactSub?8:12;
   int scopeCapY=heroBottom+heroToScope,scopeY=scopeCapY+CapH+CapGap,profileY=scopeY+ScopeH+scopeToProfile;
   // Clamp profileH monotonically on vertically capped monitors (e.g. 192 DPI on 1080p) so a 1-line
   // state never demands more extent than a 2-line state (which caused 731<->752 AutoScroll oscillation).
   int bottomMargin=(compactSub||tightHeight)?6:10;
   int availForCard=pageH-bottomMargin-profileY;
   int profileH=Math.Max((compactSub||tightHeight)?118:136,Math.Min(178,availForCard));
   int cardBottom=profileY+profileH;
   int secondY=cardBottom+6;
   return new BridgeLayoutInfo(hasSub,subY,subH,mainY,heroBottom,scopeCapY,scopeY,profileY,profileH,secondY);
  }
  internal int BridgeCardUnits=>ComputeBridgeLayout().ProfileH;
  internal void LayoutMainActionButtons()=>LayoutMainActionButtons(null,null);
  void LayoutMainActionButtons(int? availWidthPx,int? mainYOverride){
   var page=pages[TabBridge];
   if(page==null||bridge==null)return;
   float scale=LayoutScale;int R(int value)=>(int)Math.Round(value*scale);
   int available=availWidthPx??(page.ClientSize.Width>0?page.ClientSize.Width:R(W));
   int fullW=Math.Max(1,available-R(28)),leftX=R(14),btnH=R(MainH);
   int mainTop=R(mainYOverride??ComputeBridgeLayout(available).MainY)+page.AutoScrollPosition.Y;
   int minW=R(210),maxBtnW=Math.Max(minW,available-R(48));
   foreach(var action in new[]{bridge,fixBtn,altBtn}){
    if(action==null)continue;
    int targetW=Math.Min(maxBtnW,Math.Max(minW,action.PreferredWidth()));
    int btnX=leftX+(fullW-targetW)/2;
    action.SetBounds(btnX,mainTop,targetW,btnH);
   }
  }
  internal void LayoutBridge(){
   if(scopeSel==null||pages[TabBridge]==null)return;
   var page=pages[TabBridge];
   float scale=LayoutScale;int R(int value)=>(int)Math.Round(value*scale);
   float scNow=Math.Max(1f,scale);
   bool tightHeight=page.ClientSize.Height>0&&(int)Math.Round(page.ClientSize.Height/scNow) is >=240 and <460;
   // Match TabInfo/TabPatch and force WinForms AutoScroll to settle synchronously before comparing width
   // so toggling the vertical scrollbar never leaves controls laid out for the previous ClientSize.Width.
   for(int pass=0;pass<3;pass++){
    int measureW=page.ClientSize.Width>0?page.ClientSize.Width:R(W);
    var lay=ComputeBridgeLayout(measureW);
    int extentPx=R(lay.ProfileY+lay.ProfileH+((tightHeight||(lay.SubVisible&&lay.SubH>26))?6:10));
    bool needScroll=extentPx>page.ClientSize.Height;
    if(!needScroll){
     if(page.AutoScrollMinSize!=Size.Empty)page.AutoScrollMinSize=Size.Empty;
     if(page.AutoScrollPosition!=Point.Empty)page.AutoScrollPosition=Point.Empty;
     if(page.AutoScroll)page.AutoScroll=false;
    }else{
     if(!page.AutoScroll)page.AutoScroll=true;
     Size wantMin=new Size(0,extentPx);
     if(page.AutoScrollMinSize!=wantMin)page.AutoScrollMinSize=wantMin;
    }
    page.PerformLayout();
    int available=page.ClientSize.Width>0?page.ClientSize.Width:R(W);
    if(available!=measureW&&pass<2)continue;
    int scroll=needScroll?page.AutoScrollPosition.Y:0;
    int logoPx=R(LogoS);
    bigLogo.SetBounds((available-logoPx)/2,R(LogoY)+scroll,logoPx,logoPx);
    statusLabel.SetBounds(R(24),R(StatusY)+scroll,Math.Max(1,available-R(48)),R(26));
    subLabel.Visible=lay.SubVisible;
    subLabel.SetBounds(R(24),R(lay.SubY)+scroll,Math.Max(1,available-R(48)),R(lay.SubH));
    LayoutMainActionButtons(available,lay.MainY);
    if(profileCaption!=null)profileCaption.Visible=false;
    scopeCaption.SetBounds(R(14),R(lay.ScopeCapY)+scroll,Math.Max(1,available-R(28)),R(CapH));
    if(page is BridgeHeroPage hp){
     var heroRect=new Rectangle(R(14),R(HeroY)+scroll,Math.Max(1,available-R(28)),Math.Max(1,R(lay.HeroBottom-HeroY)));
     hp.SetHero(heroRect,ResolveHeroTone(),scopeCaption.Bounds,scopeCaption.Text);
    }
    scopeSel.SetBounds(R(14),R(lay.ScopeY)+scroll,Math.Max(1,available-R(28)),R(ScopeH));
    profileSelect.SetBounds(R(14),R(lay.ProfileY)+scroll,Math.Max(1,available-R(28)),R(lay.ProfileH));
    int telTop=profileSelect.Height<R(132)?R(CardHeaderH+4):R(CardHeaderH+8);
    int telPadB=profileSelect.Height<R(132)?R(4):R(8);
    profileTelemetry.SetBounds(R(14),telTop,Math.Max(1,profileSelect.Width-R(28)),Math.Max(1,profileSelect.Height-telTop-telPadB));
    if(detailsLink!=null){
     int linkH=R(SecondH);
     int stripTop=profileSelect.Bottom;
     int stripBottom=Math.Max(stripTop+linkH+R(8),page.ClientSize.Height+scroll);
     int optical=Math.Max(1,(int)Math.Round(1f*scale));
     int linkTop=Math.Min(stripBottom-linkH-R(2),stripTop+(stripBottom-stripTop-linkH)/2+optical);
     detailsLink.SetBounds(R(14),linkTop,Math.Max(1,available-R(28)),linkH);
    }
    page.PerformLayout();
    if(page.ClientSize.Width==available||page.ClientSize.Width<=0)break;
   }
  }
  Panel overlayBackdrop;
  void EnsureOverlayBackdrop(){
   if(overlayBackdrop!=null||IsDisposed)return;
   overlayBackdrop=new Panel{BackColor=Theme.Bg,Visible=false};
   Controls.Add(overlayBackdrop);
  }
  void SyncOverlayBackdrop(){
   if(IsDisposed)return;
   Control active=browserPanel?.Visible==true?(Control)browserPanel:detailsPanel?.Visible==true?(Control)detailsPanel:null;
   if(active!=null){
    EnsureOverlayBackdrop();
    int top=(int)Math.Round(ChromeH*LayoutScale);
    int w=nav!=null&&nav.Width>0?nav.Width:ClientSize.Width;
    int bot=nav!=null&&nav.Top>top?nav.Top:ClientSize.Height;
    overlayBackdrop.SetBounds(0,top,Math.Max(1,w),Math.Max(1,bot-top));
    overlayBackdrop.Visible=true;
    overlayBackdrop.BringToFront();
    active.BringToFront();
   }else if(overlayBackdrop!=null){
    overlayBackdrop.Visible=false;
   }
  }
  HeroTone ResolveHeroTone(){
   if(busy||Checking)return HeroTone.Busy;
   if(recoveryNeeded||RequiresRestoreAction||ServiceHasFailure||altHostsDrifted||(health?.Kind==HealthKind.Drift&&needsRestore)||(!isActive&&(!altHostsActive||health?.Kind==HealthKind.Drift||lastCode=="RECOVERY_REQUIRED"||lastCode=="HOSTS_CONFLICT"||lastCode=="ALT_HOSTS_MISMATCH")&&statusDetail!=null))return HeroTone.Error;
   if(BridgeVerified)return HeroTone.Verified;
   if(BrowserUnconfirmed||partialBridge||ServiceHasWarnings||trustRevokedWhileActive||evidenceUncertain||altHostsActive||(needsRestore&&!isActive))return HeroTone.Warning;
   if(isActive)return HeroTone.Applied;
   return HeroTone.Idle;
  }
  LogoBadge ResolveLogoBadge(){
   if(busy||Checking)return LogoBadge.None;
   return ResolveHeroTone() switch{
    HeroTone.Verified=>LogoBadge.Verified,
    HeroTone.Applied=>LogoBadge.Applied,
    HeroTone.Warning=>LogoBadge.Warning,
    HeroTone.Error=>LogoBadge.Error,
    _=>LogoBadge.Off
   };
  }

  static readonly TimeSpan BridgeVerificationFreshness=TimeSpan.FromMinutes(60);
  readonly PillButton serviceDoctor=new PillButton(),benchLogs=new PillButton();
  ToolStripMenuItem trayDoctor;
  DoctorReport serviceReport;string serviceContext;long serviceRevision;
  bool doctorRunning;CancellationTokenSource doctorCts;
  string observedCatalogRevision;
  string CatalogEvidenceRevision()=>diagnosticUi.CatalogRevision();
  [StructLayout(LayoutKind.Sequential)]struct ServiceClientRect{public int Left,Top,Right,Bottom;}
  [DllImport("user32.dll")]static extern bool GetClientRect(IntPtr window,out ServiceClientRect rectangle);
  readonly System.Collections.Generic.Dictionary<Control,int> pageDesignWidths=new System.Collections.Generic.Dictionary<Control,int>();
  void RememberPageWidths(){for(int i=1;i<pages.Length;i++)foreach(Control child in pages[i].Controls)pageDesignWidths[child]=child.Width;}
  bool CurrentServiceReport=>serviceReport!=null&&serviceRevision==Volatile.Read(ref evidenceSerial)&&serviceContext==HealthContext()&&serviceReport.Utc<=DateTime.UtcNow&&DateTime.UtcNow-serviceReport.Utc<Doctor.Freshness;
  bool ServiceReady=>!busy&&!recoveryNeeded&&!evidenceUncertain&&!trustRevokedWhileActive&&!partialBridge&&CurrentServiceReport&&(serviceReport.Readiness.State==ReadinessState.Ready||serviceReport.Readiness.State==ReadinessState.LikelyReady)&&serviceReport.Readiness.Completeness==EvidenceCompleteness.Complete&&serviceReport.Readiness.Required>0&&serviceReport.Readiness.Confirmed==serviceReport.Readiness.Required;
  bool ServiceHasWarnings=>CurrentServiceReport&&(serviceReport.HasWarnings||serviceReport.Readiness.State==ReadinessState.Partial||serviceReport.Readiness.State==ReadinessState.Degraded);
  bool ServiceHasFailure=>CurrentServiceReport&&serviceReport.Readiness.State==ReadinessState.Failed;
  bool HasFreshBridgeCheck=>checksPassed&&!evidenceUncertain&&networkEvidenceUtc!=default&&networkEvidenceUtc<=DateTime.UtcNow&&DateTime.UtcNow-networkEvidenceUtc<BridgeVerificationFreshness;
  bool BridgeVerified=>TransportConfirmed&&!BrowserUnconfirmed&&!HasLegacyGoogleUpgrade&&!HasLegacyCoreUpgrade;
  bool TransportConfirmed=>isActive&&!busy&&!recoveryNeeded&&!partialBridge&&!trustRevokedWhileActive&&!evidenceUncertain&&health==null&&!ServiceHasWarnings&&!ServiceHasFailure&&(ServiceReady||HasFreshBridgeCheck);
  bool AutoVerifyRunning=>isActive&&healthRunning&&!busy&&!recoveryNeeded&&!TransportConfirmed;
  void BuildServiceStatus(Panel page){
   var diagnostics=pages[TabBench];
   Btn(diagnostics,benchLogs,L.T("Логи"),new Rectangle(22+(W-36)/2,PageBottom-HeaderH-44,(W-36)/2,36),Theme.Raised,ShowLogs);
   benchLogs.Icon=IconKind.Terminal;benchLogs.Subtle=false;benchLogs.Font=benchRun.Font;
   BtnAsync(logsPanel,serviceDoctor,L.T("Диагностика"),new Rectangle(14,PageBottom-HeaderH-42,(W-36)/2,34),Theme.Soft,()=>DoctorAsync());
   serviceDoctor.Icon=IconKind.Pulse;serviceDoctor.Font=Theme.FontSupport(true);
   bridge.AccessibleName=L.T("Основная команда");scopeSel.AccessibleName=L.T("Сервисы");profileSelect.AccessibleName=L.T("Провайдер");
   bridge.AccessibleRole=AccessibleRole.PushButton;serviceDoctor.AccessibleRole=AccessibleRole.PushButton;benchLogs.AccessibleRole=AccessibleRole.PushButton;
   scopeSel.AccessibleRole=AccessibleRole.Grouping;profileSelect.AccessibleRole=AccessibleRole.ComboBox;
   bridge.TabIndex=0;scopeSel.TabIndex=1;profileSelect.TabIndex=2;benchLogs.TabIndex=3;
   LayoutBench();
   UpdateServiceStatus();
   FitServiceViewport();
  }
  // Point fonts use the desktop HDC when WinForms measures them. Keep the original
  // design sizes and resolve them at the window DPI just like the owner-drawn rows.
  readonly System.Collections.Generic.List<(Control control,float points,bool bold,bool mono)> pageFonts=new();
  readonly System.Collections.Generic.HashSet<Control> capturedFontControls=new();
  int pageFontDpi;
  void CaptureControlFonts(Control root){
   if(root==null)return;
   void Capture(Control parent){
    foreach(Control c in parent.Controls){
     if(!capturedFontControls.Contains(c)&&c is (Label or PillButton or Segmented or PillSelect or ToggleRow or LinkRow or InfoLinkRow or ServicePicker or TextBox or RichTextBox or PathLabel or DarkCheckBox or DarkListBox or BrowserList or VerdictLine)){
      var f=c.Font;
      if(f!=null&&f.Unit==GraphicsUnit.Point){
       bool isMono=string.Equals(f.FontFamily.Name,Theme.MonoFont,StringComparison.OrdinalIgnoreCase);
       bool isEmbedded=f.FontFamily.Name.StartsWith("AGDNS Sans",StringComparison.Ordinal);
       if(isEmbedded||isMono){
        capturedFontControls.Add(c);
        pageFonts.Add((c,f.SizeInPoints,Theme.IsBoldWeight(f),isMono));
       }
      }
     }
     if(c.HasChildren)Capture(c);
    }
   }
   Capture(root);
   pageFontDpi=0;
  }
  void CapturePageFonts(){
   CaptureControlFonts(windowBar);
   CaptureControlFonts(updateBanner);
   CaptureControlFonts(updateToast);
   foreach(var page in pages)CaptureControlFonts(page);
   CaptureControlFonts(detailsPanel);
   CaptureControlFonts(browserPanel);
   CaptureControlFonts(logsPanel);
   CaptureControlFonts(changelogPanel);
   CaptureControlFonts(diagnosticPanel);
   pageFontDpi=0;
  }
  void ScalePageFonts(){
   if(pageFontDpi==DeviceDpi||pageFonts.Count==0)return;
   pageFontDpi=DeviceDpi;
   foreach(var (control,points,bold,mono) in pageFonts){
    if(control.IsDisposed)continue;
    control.Font=mono?Theme.CachedMonoFont(points,LayoutScale):Theme.CachedPaintFont(points,LayoutScale,bold);
   }
   if(changelogBox!=null&&!changelogBox.IsDisposed&&changelogBox.IsHandleCreated&&changelogPanel!=null&&changelogPanel.Visible){
    PopulateChangelogBox();
    LayoutChangelogInner();
   }
  }
  internal static int FitWrappedLabelHeight(Label l,int width,int minH,float scale){
   int w=Math.Max(1,width);
   int h=Math.Max(minH,Math.Max(l.Font.Height,l.GetPreferredSize(new Size(w,0)).Height));
   string text=l.Text??"";
   if(text.Length>0){
    h=Math.Max(h,TextRenderer.MeasureText(text,l.Font,new Size(w,int.MaxValue/4),TextFormatFlags.WordBreak).Height);
    if(!l.AutoEllipsis&&scale>0&&scale<1.9f){
     float wu=w/scale;
     foreach(float dpi in new[]{96f,120f,144f,192f}){
      using var f=Theme.CreatePixelFont(l.Font,Theme.LogicalPoints(l.Font,scale)*dpi/72f);
      int mh=TextRenderer.MeasureText(text,f,new Size(Math.Max(1,(int)(wu*dpi/96f)),int.MaxValue/4),TextFormatFlags.WordBreak).Height;
      h=Math.Max(h,(int)Math.Ceiling(mh*96f/dpi*scale));
     }
    }
   }
   return h;
  }

  // Windows can cap a fixed form to the monitor while WinForms still caches the
  // requested DPI-scaled ClientSize. Use the actual client rectangle and keep
  // every page scrollable; the navigation bar always remains reachable.
  void FitServiceViewport(bool allTabs=true){
   if(WindowState==FormWindowState.Minimized||!IsHandleCreated||nav==null||!GetClientRect(Handle,out var rect)||rect.Right<=0||rect.Bottom<=0)return;
   float scale=LayoutScale;int R(int value)=>(int)Math.Round(value*scale);
   ScalePageFonts();
   int contentWidth=R(W);int left=Math.Max(0,(rect.Right-contentWidth)/2);
   nav.SetBounds(0,nav.Top,rect.Right,R(NavH));
   int bottom=Math.Max(100,rect.Bottom-nav.Height);
   nav.Top=bottom;nav.BringToFront();LayoutChrome(scale,rect.Right);
   bool showBanner=ShouldShowUpdateBanner;
   int bannerReserve=0;
   if(updateBanner!=null){
    if(showBanner){
     int banW=Math.Max(1,Math.Min(rect.Right,contentWidth)-R(20));
     int banH=updateBanner.PreferredHeight(scale);
     int banTop=Math.Max(R(ChromeH+80),bottom-banH-R(6));
     updateBanner.SetBounds(left+R(10),banTop,banW,banH);
     updateBanner.LayoutChildren();
     if(!updateBanner.Visible)updateBanner.Visible=true;
     updateBanner.BringToFront();
     bannerReserve=bottom-banTop+R(2);
    }else if(updateBanner.Visible){
     updateBanner.Visible=false;
    }
   }
   int pageBottom=Math.Max(R(ChromeH+80),bottom-bannerReserve);
   int selTab=nav.Selected;
   for(int i=0;i<pages.Length;i++){
    var page=pages[i];if(page==null)continue;
    if(!allTabs&&i!=selTab&&i!=TabBridge)continue;
    if(i!=TabBridge)page.AutoScroll=true;
    int top=R(ChromeH+(i==TabBridge?0:HeaderH));
    int pageH=i==TabBridge?pageBottom-top:pageBottom-top-R(HeaderH);
    page.SetBounds(left,top,Math.Min(rect.Right,contentWidth),Math.Max(80,pageH));
    // Reserve the actual vertical scrollbar width so a tall secondary page
    // never acquires a second, horizontal scrollbar at its right edge.
    if(i!=TabBridge){
     void FitWidths(){
      int edge=page.ClientSize.Width-R(14);
      foreach(Control child in page.Controls)if(pageDesignWidths.TryGetValue(child,out var width))child.Width=Math.Max(1,Math.Min(R(width),edge-child.Left));
     }
     if(i==TabSettings){
      LayoutSettings();
     }else if(i==TabInfo){
      int width=page.ClientSize.Width;
      LayoutInfo();
      if(page.ClientSize.Width!=width)LayoutInfo();
     }else if(i==TabPatch){
      int prevW=page.ClientSize.Width;
      int need=LayoutPatch();
      Size wantMin=need>page.ClientSize.Height?new Size(0,need):Size.Empty;
      if(page.AutoScrollMinSize!=wantMin){page.AutoScrollMinSize=wantMin;}
      if(page.ClientSize.Width!=prevW){
       need=LayoutPatch();
       Size wantMin2=need>page.ClientSize.Height?new Size(0,need):Size.Empty;
       if(page.AutoScrollMinSize!=wantMin2){page.AutoScrollMinSize=wantMin2;}
      }
     }else if(i==TabBench){
      LayoutBench();
     }else{
      FitWidths();
     }
    }
    if(i==TabBridge)LayoutBridge();
   }
   int overlayW=Math.Max(1,Math.Min(rect.Right,contentWidth)-R(28));
   foreach(var overlay in new[]{detailsPanel,browserPanel})if(overlay!=null&&(allTabs||overlay.Visible)){
    overlay.Left=left+R(14);overlay.Top=R(ChromeH+6);overlay.Width=overlayW;
    if(overlay!=detailsPanel){
     overlay.AutoScroll=true;
     overlay.Height=Math.Max(R(220),bottom-R(ChromeH+14));
     if(overlay==browserPanel)LayoutBrowserPanel();
    }
   }
   SyncOverlayBackdrop();
   if(allTabs||diagnosticPanel?.Visible==true)FitDiagnostic();
   if(allTabs||logsPanel?.Visible==true)FitLogs();
   if(allTabs||changelogPanel?.Visible==true)FitChangelogScreen();
   if(detailsPanel!=null&&detailsBox!=null&&(allTabs||detailsPanel.Visible)){
    detailsPanel.Height=Math.Max(R(220),bottom-R(ChromeH+14));
    detailsClose.Bounds=new Rectangle(Math.Max(R(18),detailsPanel.Width-R(18)-R(92)),R(12),R(92),R(28));
    detailsTitle.Bounds=new Rectangle(R(18),R(12),Math.Max(1,detailsClose.Left-R(26)),R(26));
    detailsCopy.Bounds=new Rectangle(R(18),detailsPanel.Height-R(46),Math.Max(1,detailsPanel.Width-R(36)),R(34));
    if(detailsBody!=null){
     detailsBody.Bounds=new Rectangle(R(18),R(48),Math.Max(1,detailsPanel.Width-R(36)),Math.Max(R(40),detailsCopy.Top-R(10)-R(48)));
     LayoutDetailsBox();
    }else{
     detailsBox.Height=Math.Max(R(40),detailsCopy.Top-R(10)-detailsBox.Top);
    }
    detailsScroll?.SyncFromTarget();
    LayoutDetailsActions();
   }
  }
  protected override void OnSizeChanged(EventArgs e){
   base.OnSizeChanged(e);
   if(WindowState==FormWindowState.Minimized||!IsHandleCreated||IsDisposed)return;
   FitServiceViewport();
   if(!exiting&&IsHandleCreated&&!IsDisposed){
    try{BeginInvoke(new Action(()=>{if(!exiting&&!IsDisposed)UpdateButtons();}));}
    catch(Exception ex)when(ex is InvalidOperationException||ex is ObjectDisposedException){}
   }
  }
  protected override void OnShown(EventArgs e){
   PerfLog.Mark("form shown");
   try{base.OnShown(e);FixWindowSize();FitServiceViewport();UpdateButtons();}
   finally{PublishFirstFrame();}
   if(windowSession.Interactive)_=RefreshInstalledAppsAsync();
   if(PerfLog.On){
    EventHandler idle=null;
    idle=(_,__)=>{Application.Idle-=idle;PerfLog.Mark("first idle after shown");};
    Application.Idle+=idle;
   }
  }
  protected override void OnDpiChanged(DpiChangedEventArgs e){
   base.OnDpiChanged(e);
   if(!exiting&&IsHandleCreated&&!IsDisposed){
    try{BeginInvoke(new Action(()=>{if(!exiting&&!IsDisposed)UpdateButtons();}));}
    catch(Exception ex)when(ex is InvalidOperationException||ex is ObjectDisposedException){}
   }
  }
  void UpdateServiceStatus(){
   string revision=CatalogEvidenceRevision();
   if(observedCatalogRevision!=null&&observedCatalogRevision!=revision){
    Interlocked.Increment(ref evidenceSerial);opSerial++;checksPassed=false;networkEvidenceUtc=default;speed=null;evidenceUncertain=needsRestore;
    serviceReport=null;offer=null;
   }
   observedCatalogRevision=revision;
   scopeSel.AccessibleName=L.T("Сервисы");profileSelect.AccessibleName=L.T("Провайдер");
   serviceDoctor.Enabled=!busy&&!doctorRunning&&!reportRunning;
   reportBtn.Enabled=!busy&&!reportRunning&&!doctorRunning;
   diagBtn.Enabled=!busy&&!reportRunning&&!doctorRunning;
   diagnosticView?.SetRunning(busy||doctorRunning||reportRunning);
   if(trayDoctor!=null){trayDoctor.Text=L.T("Диагностика (F6)");trayDoctor.Enabled=serviceDoctor.Enabled;}
  }
  void AddServiceTray(ContextMenuStrip menu){
   trayDoctor=new ToolStripMenuItem();trayDoctor.Click+=async(_,__)=>{ShowWindow();await DoctorAsync();};
   menu.Items.Add(trayDoctor);
  }
  int? diagnosticReturnTab;
  bool restoringDiagnosticTab;
  void CloseDiagnosticPanel(bool restoreTab){
   doctorCts?.Cancel();
   if(diagnosticPanel!=null)diagnosticPanel.Visible=false;
   int? backTab=diagnosticReturnTab;
   diagnosticReturnTab=null;
   if(restoreTab&&backTab.HasValue&&backTab.Value>=0&&backTab.Value<NavBar.Count&&nav.Selected!=backTab.Value){
    restoringDiagnosticTab=true;
    try{nav.Selected=backTab.Value;}finally{restoringDiagnosticTab=false;}
   }
   LeaveOverlayFocus();
  }

  async Task DoctorAsync(string focusLayerId=null){
   if(busy||doctorRunning||reportRunning||IsDisposed||!diagnosticUi.CanRunDoctor)return;
   if(!diagnosticReturnTab.HasValue&&nav.Selected!=TabBench)diagnosticReturnTab=nav.Selected;
   if(nav.Selected!=TabBench){
    restoringDiagnosticTab=true;
    try{nav.Selected=TabBench;}finally{restoringDiagnosticTab=false;}
   }
   doctorRunning=true;
   try{
    UpdateButtons();if(windowSession.Interactive)ShowDiagnostic();
    int operationAtStart=opSerial;
    var captured=CaptureDiagnosticContext();
    using var cts=CancellationTokenSource.CreateLinkedTokenSource(lifeCts.Token);
    doctorCts=cts;cts.CancelAfter(TimeSpan.FromSeconds(45));
    var report=await diagnosticUi.RunDoctorAsync(cts.Token);
    if(IsDisposed)return;
    // Even a no-change operation supersedes in-flight evidence from before it.
    if(cts.IsCancellationRequested||busy||operationAtStart!=opSerial||captured.Revision!=Volatile.Read(ref evidenceSerial)||captured.Context!=HealthContext()){
     if(windowSession.Interactive&&diagnosticPanel.Visible)ShowDiagnostic(null,L.En?"Context changed · run the check again":"Условия изменились · повторите проверку");
     return;
    }
    serviceReport=report;serviceContext=captured.Context;serviceRevision=captured.Revision;
    if(windowSession.Interactive&&diagnosticPanel.Visible)ShowDiagnostic(report,null,focusLayerId);
   }catch(OperationCanceledException){if(windowSession.Interactive&&!IsDisposed&&diagnosticPanel.Visible)ShowDiagnostic(null,L.En?"Check cancelled":"Проверка отменена");}catch(Exception e){if(!IsDisposed){LogEvent(L.T("Самодиагностика не завершена"),"Doctor error: "+e.Message,"ERR");if(windowSession.Interactive&&diagnosticPanel.Visible)ShowDiagnostic(null,L.En?"Check failed · see Logs":"Проверка не завершена · см. Логи");}}
   finally{doctorCts=null;doctorRunning=false;if(!IsDisposed)UpdateButtons();}
  }
 }
}
