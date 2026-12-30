using System;
using System.Collections.Generic;
using System.ComponentModel;
using System.Drawing;
using System.Drawing.Drawing2D;
using System.Linq;
using System.Threading.Tasks;
using System.Windows.Forms;

namespace AGDNS {
 // The browsers installed here, one per row: the program's own icon, the name, optional default tag, and a radio mark. The last row is always "Другой / не знаю".
 internal sealed partial class BrowserList:Surface {
  public sealed class Item{public string Id,Name;public Bitmap Icon;public bool IsDefault;}
  public readonly List<Item> Items=new List<Item>();int sel=-1,hot=-1;
  readonly List<Anim> hoverAnims=new List<Anim>();
  void EnsureHoverAnims(){while(hoverAnims.Count<Items.Count)hoverAnims.Add(new Anim(this,0f,Theme.HoverMs));}
  void UpdateHoverAnims(){
   EnsureHoverAnims();
   for(int i=0;i<hoverAnims.Count;i++)hoverAnims[i].To(i==hot?1f:0f,!Motion.Enabled);
  }
  public event EventHandler SelectedChanged;   // raised by the user's click only
  [Browsable(false),DesignerSerializationVisibility(DesignerSerializationVisibility.Hidden)]public int SelectedIndex{get=>sel;set{if(value<-1||value>=Items.Count)return;sel=value;Invalidate();}}
  public string SelectedId=>sel>=0&&sel<Items.Count?Items[sel].Id:null;
  public BrowserList(){Cursor=Cursors.Hand;Font=Theme.F(Theme.RowTitlePt);AccessibleRole=AccessibleRole.List;AccessibleName=L.En?"Browser":"Браузер";}
  protected override AccessibleObject CreateAccessibilityInstance()=>new ListAccessible(this);
  sealed class ListAccessible:ControlAccessibleObject{
   readonly BrowserList owner;public ListAccessible(BrowserList o):base(o){owner=o;}
   public override AccessibleRole Role=>AccessibleRole.List;
   public override int GetChildCount()=>owner.Items.Count;
   public override AccessibleObject GetChild(int index)=>index>=0&&index<owner.Items.Count?new ItemAccessible(owner,index):null;
   public override AccessibleObject GetSelected()=>owner.sel>=0&&owner.sel<owner.Items.Count?GetChild(owner.sel):null;
  }
  sealed class ItemAccessible:AccessibleObject{
   readonly BrowserList owner;readonly int index;public ItemAccessible(BrowserList o,int i){owner=o;index=i;}
   public override string Name{get=>index<owner.Items.Count?owner.Items[index].Name:"";set{}}
   public override AccessibleRole Role=>AccessibleRole.RadioButton;
   public override AccessibleObject Parent=>owner.AccessibilityObject;
   public override AccessibleStates State=>AccessibleStates.Selectable|AccessibleStates.Focusable|(owner.Enabled?AccessibleStates.None:AccessibleStates.Unavailable)|(owner.sel==index?AccessibleStates.Checked|AccessibleStates.Selected|(owner.Focused?AccessibleStates.Focused:AccessibleStates.None):AccessibleStates.None);
   public override Rectangle Bounds{get{float rh=owner.RowH;return owner.RectangleToScreen(new Rectangle(0,(int)(index*rh),owner.Width,(int)rh));}}
   public override void DoDefaultAction(){if(owner.Enabled&&index>=0&&index<owner.Items.Count){owner.sel=index;owner.Invalidate();owner.SelectedChanged?.Invoke(owner,EventArgs.Empty);}}
  }
  protected override bool IsInputKey(Keys key)=>key==Keys.Up||key==Keys.Down||key==Keys.Home||key==Keys.End||base.IsInputKey(key);
  protected override void OnKeyDown(KeyEventArgs e){
   if(Enabled&&Items.Count>0&&(e.KeyCode==Keys.Up||e.KeyCode==Keys.Down||e.KeyCode==Keys.Home||e.KeyCode==Keys.End)){
    int next=e.KeyCode==Keys.Home?0:e.KeyCode==Keys.End?Items.Count-1:Math.Clamp(sel+(e.KeyCode==Keys.Up?-1:1),0,Items.Count-1);
    if(next!=sel){sel=next;Invalidate();SelectedChanged?.Invoke(this,EventArgs.Empty);}e.Handled=true;
   }base.OnKeyDown(e);
  }
  protected override void Dispose(bool disposing){if(disposing){foreach(var it in Items)it.Icon?.Dispose();Items.Clear();}base.Dispose(disposing);}
  float RowH=>Items.Count==0?Height:Height/(float)Items.Count;
  int At(int y)=>Items.Count==0?-1:Math.Max(0,Math.Min(Items.Count-1,(int)(y/RowH)));
  protected override void OnMouseMove(MouseEventArgs e){base.OnMouseMove(e);int i=At(e.Y);if(i!=hot){hot=i;UpdateHoverAnims();Invalidate();}}
  protected override void OnMouseLeave(EventArgs e){base.OnMouseLeave(e);if(hot!=-1){hot=-1;UpdateHoverAnims();Invalidate();}}
  protected override void OnMouseClick(MouseEventArgs e){base.OnMouseClick(e);if(!Enabled)return;int i=At(e.Y);if(i>=0&&i!=sel){sel=i;Invalidate();SelectedChanged?.Invoke(this,EventArgs.Empty);}}
  protected override void OnPaint(PaintEventArgs e){
   var g=e.Graphics;g.SmoothingMode=SmoothingMode.AntiAlias;float k=K,rh=RowH;
   EnsureHoverAnims();
   var tagFont=Theme.CachedPaintFont(Theme.RowSubPt,k);
   string defTag=L.En?"Default":"Основной";
   int tagReserve=(int)Math.Ceiling(TextRenderer.MeasureText(g,defTag,tagFont,new Size(200,30),TextFormatFlags.NoPadding|TextFormatFlags.SingleLine).Width+12*k);
   for(int i=0;i<Items.Count;i++){
    var row=new RectangleF(0,i*rh+1,Width-1,rh-2);bool on=i==sel;
    float hv=i<hoverAnims.Count?hoverAnims[i].Value:(i==hot?1f:0f);
    Color fill=on?Theme.NavSel:Theme.Mix(Theme.Field,Theme.RowHover,hv);
    using(var p=Theme.Round(row,Theme.RadiusCtrl*k)){
     using(var b=new SolidBrush(fill))g.FillPath(b,p);
     using(var pen=new Pen(on?Theme.SegmentRim:Theme.Line))g.DrawPath(pen,p);
    }
    float maxTile=Math.Max(14f*k,row.Height-6f*k);
    float tile=Math.Min(22f*k,maxTile),tx=10f*k,ty=row.Y+(row.Height-tile)/2f;
    float icon=Math.Min(18f*k,Math.Max(12f*k,tile-4f*k)),ix=tx+(tile-icon)/2f,iy=ty+(tile-icon)/2f;
    var it=Items[i];
    if(it.Icon!=null){g.InterpolationMode=InterpolationMode.HighQualityBicubic;g.DrawImage(it.Icon,new RectangleF(ix,iy,icon,icon));}
    else using(var p=Theme.Round(new RectangleF(tx,ty,tile,tile),Math.Min(Theme.RadiusSm*k,tile/2f)))using(var b=new SolidBrush(Theme.Raised)){g.FillPath(b,p);Icons.Draw(g,IconKind.Globe,new RectangleF(ix,iy,icon,icon),Theme.TextSub);}
    int rightPad=(int)(40*k)+(it.IsDefault?tagReserve:0);
    TextRenderer.DrawText(g,it.Name,Font,new Rectangle((int)(44*k),(int)row.Y,Math.Max(1,Width-(int)(44*k)-rightPad),(int)row.Height),Enabled?Theme.Text:Theme.Muted,TextFormatFlags.VerticalCenter|TextFormatFlags.SingleLine|TextFormatFlags.NoPadding|TextFormatFlags.EndEllipsis);
    if(it.IsDefault){
     var tagRect=new Rectangle(Width-(int)(36*k)-tagReserve,(int)row.Y,tagReserve,(int)row.Height);
     TextRenderer.DrawText(g,defTag,tagFont,tagRect,Theme.Muted,TextFormatFlags.VerticalCenter|TextFormatFlags.Right|TextFormatFlags.SingleLine|TextFormatFlags.NoPadding);
    }
    float rr=8*k,rx=Width-22*k,ry=row.Y+row.Height/2;
    using(var pen=new Pen(on?Theme.AccentHover:Theme.Muted,1.5f*k))g.DrawEllipse(pen,rx-rr,ry-rr,rr*2,rr*2);
    if(on)using(var b=new SolidBrush(Theme.AccentHover))g.FillEllipse(b,rx-rr/2f,ry-rr/2f,rr,rr);
   }
   if(Focused&&ShowFocusCues)Theme.FocusRing(g,this,10);
  }
 }

 // The answer of the browser check: one sentence behind a coloured dot, in the place of the sub-title (at most two lines).
 internal sealed class VerdictLine:Surface{
  public Color Tone=Theme.Muted;public string Headline="";
  public VerdictLine(){Font=Theme.FontSupport();}
  public void Show(Color tone,string headline){if(Tone==tone&&Headline==headline)return;Tone=tone;Headline=headline;Invalidate();}
  protected override void OnPaint(PaintEventArgs e){
   var g=e.Graphics;g.SmoothingMode=SmoothingMode.AntiAlias;float k=K;
   const TextFormatFlags f=TextFormatFlags.WordBreak|TextFormatFlags.NoPadding|TextFormatFlags.EndEllipsis;
   int x=(int)(16*k),w=Math.Max(1,Width-x);
   int lh=TextRenderer.MeasureText(g,"Ag",Font,new Size(w,int.MaxValue/4),f).Height;
   using(var br=new SolidBrush(Tone))g.FillEllipse(br,1*k,(lh-8*k)/2f+1*k,8*k,8*k);   // the dot sits on the middle of the first line
   TextRenderer.DrawText(g,Headline,Font,new Rectangle(x,0,w,Height),Theme.Text,f);
  }
 }

 // Rounded warning/feedback label kept as a direct child of browserPanel so Bounds stay panel-relative.
 internal sealed class RoundedNoteLabel:Label {
  public Color CardFill=Color.Transparent,CardBorder=Color.Transparent;
  public float CornerRadius=Theme.RadiusCtrl;
  public RoundedNoteLabel(){AutoSize=false;DoubleBuffered=true;BackColor=Color.Transparent;UseMnemonic=false;}
  protected override void OnPaint(PaintEventArgs e){
   float k=Theme.ScaleOf(this);
   if(CardFill!=Color.Transparent||CardBorder!=Color.Transparent){
    e.Graphics.SmoothingMode=SmoothingMode.AntiAlias;
    var r=new RectangleF(0.5f,0.5f,Math.Max(1f,Width-1f),Math.Max(1f,Height-1f));
    using var p=Theme.Round(r,CornerRadius*k);
    if(CardFill!=Color.Transparent)using(var b=new SolidBrush(CardFill))e.Graphics.FillPath(b,p);
    if(CardBorder!=Color.Transparent)using(var pen=new Pen(CardBorder,Math.Max(1f,k)))e.Graphics.DrawPath(pen,p);
   }
   var inner=new Rectangle(Padding.Left,Padding.Top,Math.Max(1,Width-Padding.Horizontal),Math.Max(1,Height-Padding.Vertical));
   TextRenderer.DrawText(e.Graphics,Text??"",Font,inner,ForeColor,TextFormatFlags.WordBreak|TextFormatFlags.NoPrefix|TextFormatFlags.VerticalCenter);
  }
 }

 public sealed partial class MainForm {
  RoundPanel browserPanel;Label browserTitle;RoundedNoteLabel browserNote;BrowserList browserList;VerdictLine verdictLine;Func<string> verdictFn;
  readonly PillButton browserInject=new PillButton(),browserInjectAll=new PillButton(),browserRollback=new PillButton(),browserOpen=new PillButton(),browserRecheck=new PillButton(),browserBack=new PillButton(),browserContinue=new PillButton();
  List<BrowserInfo> browsers=new List<BrowserInfo>();BrowserInfo browserInfo;BrowserVerdict browserVerdict;BrowserInjectStatus browserInjectStatus=new BrowserInjectStatus();
  System.Threading.Tasks.TaskCompletionSource<bool> browserTcs;bool browserForScope,browserWarned,browserBypasses,browserBuiltInVpnActive,browserPendingRestart,browserInjectBusy;int browserSerial;Task browserWork=Task.CompletedTask;
  BypassStatus? browserEvaluatedStatus;
  string browserEvaluatedId;
  int browserProofSerial;
  bool BrowserConfirmed=>!browserInjectBusy&&!browserInjectStatus.NeedsAttention&&!browserPendingRestart&&!browserBuiltInVpnActive
   &&browserEvaluatedStatus==BypassStatus.Follows&&!string.IsNullOrEmpty(browserEvaluatedId)&&browserEvaluatedId==settings.Browser;
  bool BrowserUnconfirmed=>isActive&&activeBridgeScope.HasFlag(BridgeScope.Google)&&!BrowserConfirmed;
  string browserInjectFeedback;
  bool browserInjectFeedbackError;
  bool browserInjectFeedbackNeutral;
  readonly IBrowserUiServices browserUi;
  const int BrowserRowH=26,BrowserMaxShown=12;

  // Top to bottom: «Назад», the question, the verdict (one sentence), the list, action buttons (auto-configure / rollback / open settings),
  // the contextual note, and at the bottom «Проверить снова» and «Продолжить» / «Готово».
  const int BackY=10,BackH=26,TitleY=40,BottomH=34;
  void BuildBrowserPanel(){
   int pw=W-28,iw=pw-36;
   browserPanel=new RoundPanel{Visible=false,Fill=Theme.Card,Border=Theme.Divider,Radius=Theme.SurfaceRadius};browserPanel.Bounds=new Rectangle(14,10,pw,PageBottom-20);Controls.Add(browserPanel);
   browserPanel.VisibleChanged+=(_,__)=>SyncOverlayBackdrop();
   browserPanel.HandleCreated+=(_,__)=>{try{SetWindowTheme(browserPanel.Handle,"DarkMode_Explorer",null);}catch{}};
   browserBack.Icon=IconKind.Back;browserBack.Font=Theme.FontSupport(true);
   Btn(browserPanel,browserBack,L.T("Назад"),new Rectangle(pw-18-96,BackY,96,BackH),Theme.Raised,()=>CloseBrowserPanel(false));
   browserTitle=MakeLabel(L.T("Какой браузер для Gemini и Google?"),Theme.Text,Theme.F(9.4f,true),new Rectangle(18,TitleY,iw,20));browserTitle.UseMnemonic=false;browserPanel.Controls.Add(browserTitle);
   verdictLine=new VerdictLine{Bounds=new Rectangle(18,TitleY+22,iw,30)};browserPanel.Controls.Add(verdictLine);
   browserList=new BrowserList{Bounds=new Rectangle(18,TitleY+56,iw,BrowserRowH*2)};browserPanel.Controls.Add(browserList);
   browserList.SelectedChanged+=(_,__)=>{browserInjectFeedback=null;browserInjectFeedbackError=false;browserInjectFeedbackNeutral=false;browserWork=EvaluateBrowserAsync();};
   BtnAsync(browserPanel,browserInject,L.T("Автонастройка"),new Rectangle(18,TitleY+120,iw,26),Theme.Accent,()=>ApplyBrowserInjectAsync(allDetected:false));
   BtnAsync(browserPanel,browserInjectAll,L.T("Все браузеры"),new Rectangle(18,TitleY+120,iw,26),Theme.Raised,()=>ApplyBrowserInjectAsync(allDetected:true));
   BtnAsync(browserPanel,browserRollback,L.T("Откатить политику"),new Rectangle(18,TitleY+124,iw,26),Theme.Raised,RollbackBrowserInjectAsync);
   Btn(browserPanel,browserOpen,L.T("Открыть настройку браузера"),new Rectangle(18,TitleY+124,iw,26),Theme.Raised,OpenBrowserSettings);
   browserNote=new RoundedNoteLabel{Text="",ForeColor=Theme.Amber,Font=Theme.F(7.8f),Bounds=new Rectangle(18,TitleY+124,iw,0),Padding=new Padding(8,3,8,3),Visible=false,CardFill=Theme.StatusWarnBg,CardBorder=Theme.Mix(Theme.StatusWarnBg,Theme.Amber,0.28f)};
   browserPanel.Controls.Add(browserNote);
   int by=PageBottom-20-BottomH-8,gap=8,wRe=152;
   browserRecheck.Icon=IconKind.Refresh;
   Btn(browserPanel,browserRecheck,L.T("Проверить снова"),new Rectangle(18,by,wRe,BottomH),Theme.Raised,()=>{browserInjectFeedback=null;browserInjectFeedbackError=false;browserInjectFeedbackNeutral=false;browserWork=LoadBrowsersAsync();});
   Btn(browserPanel,browserContinue,L.T("Продолжить"),new Rectangle(18+wRe+gap,by,iw-wRe-gap,BottomH),Theme.Accent,()=>{if(browserList.SelectedIndex>=0)CloseBrowserPanel(true);});
   browserInject.Font=browserInjectAll.Font=browserRollback.Font=browserOpen.Font=Theme.F(8.5f,true);browserRecheck.Font=browserContinue.Font=Theme.F(8.8f,true);
   browserInject.Visible=browserInjectAll.Visible=browserRollback.Visible=browserOpen.Visible=false;
  }
  // The list's height depends on how many browsers there are; action buttons and note follow cleanly.
  // Two-pass layout ensures AutoScrollMinSize never leaves children wider than ClientSize (zero horizontal scrollbar).
  void LayoutBrowserPanel(){
   if(browserPanel==null||browserList==null)return;
   float s=LayoutScale;int R(int v)=>(int)Math.Round(v*s);
   int LayoutOnce(){
    var scroll=browserPanel.AutoScrollPosition;
    int padX=R(16);
    int contentWidth=Math.Max(1,browserPanel.ClientSize.Width-2*padX);
    int left=padX+scroll.X;
    int backW=Math.Min(contentWidth,Math.Max(R(96),browserBack.CompactWidth()));
    browserBack.Bounds=new Rectangle(left+contentWidth-backW,R(BackY)+scroll.Y,backW,R(BackH));
    int titleH=Math.Max(R(20),browserTitle.GetPreferredSize(new Size(contentWidth,0)).Height);
    browserTitle.Bounds=new Rectangle(left,R(TitleY)+scroll.Y,contentWidth,titleH);
    int verdictTop=browserTitle.Bottom+R(4);
    // A changed verdict must not move the browser rows under the pointer.
    int lineH=TextRenderer.MeasureText("Ag",verdictLine.Font,Size.Empty,TextFormatFlags.SingleLine|TextFormatFlags.NoPadding).Height;
    int verdictH=Math.Clamp(2*lineH+R(2),R(18),R(36));
    verdictLine.Bounds=new Rectangle(left,verdictTop,contentWidth,verdictH);
    int listTop=verdictLine.Bottom+R(6);
    browserList.Bounds=new Rectangle(left,listTop,contentWidth,(int)Math.Round(browserList.Items.Count*BrowserRowH*s));
    int y=browserList.Bottom;
    int btnH=R(26),gap=R(5),topGap=R(6);
    // Primary auto-configure CTA + secondary "Configure all" side-by-side when both are visible.
    if(browserInject.Visible&&browserInjectAll.Visible){
     int rowTop=y+topGap;
     int avail=Math.Max(2,contentWidth-gap);
     int needPri=Math.Max(R(116),browserInject.CompactWidth());
     int needAll=Math.Max(R(84),browserInjectAll.CompactWidth());
     int sum=needPri+needAll;
     int wPri=sum<=avail?needPri+(avail-sum)*3/5:Math.Max(1,avail*needPri/sum);
     int wAll=Math.Max(1,avail-wPri);
     browserInject.Bounds=new Rectangle(left,rowTop,wPri,btnH);
     browserInjectAll.Bounds=new Rectangle(left+wPri+gap,rowTop,wAll,btnH);
     y=browserInject.Bottom;
    }else if(browserInject.Visible){
     browserInject.Bounds=new Rectangle(left,y+topGap,contentWidth,btnH);
     browserInjectAll.Bounds=new Rectangle(left,y,contentWidth,0);
     y=browserInject.Bottom;
    }else if(browserInjectAll.Visible){
     browserInject.Bounds=new Rectangle(left,y,contentWidth,0);
     browserInjectAll.Bounds=new Rectangle(left,y+topGap,contentWidth,btnH);
     y=browserInjectAll.Bottom;
    }else{
     browserInject.Bounds=new Rectangle(left,y,contentWidth,0);
     browserInjectAll.Bounds=new Rectangle(left,y,contentWidth,0);
    }
    if(browserRollback.Visible){
     browserRollback.Bounds=new Rectangle(left,y+(y==browserList.Bottom?topGap:gap),contentWidth,btnH);
     y=browserRollback.Bottom;
    }else browserRollback.Bounds=new Rectangle(left,y,contentWidth,0);
    if(browserOpen.Visible){
     browserOpen.Bounds=new Rectangle(left,y+(y==browserList.Bottom?topGap:gap),contentWidth,btnH);
     y=browserOpen.Bottom;
    }else browserOpen.Bounds=new Rectangle(left,y,contentWidth,0);
    bool hasNote=!string.IsNullOrEmpty(browserNote.Text);
    browserNote.Visible=hasNote;
    if(hasNote){
     int noteH=Math.Max(browserNote.Font.Height+R(6),browserNote.GetPreferredSize(new Size(contentWidth,0)).Height);
     browserNote.Bounds=new Rectangle(left,y+R(5),contentWidth,noteH);
     y=browserNote.Bottom;
    }else{
     browserNote.Bounds=new Rectangle(left,y,contentWidth,0);
    }
    int minFooterTop=Math.Max(0,browserPanel.ClientSize.Height-R(BottomH+8))+scroll.Y;
    int footer=Math.Max(minFooterTop,y+R(6));
    int footAvail=Math.Max(2,contentWidth-R(8));
    int needRe=Math.Max(R(112),browserRecheck.CompactWidth());
    int needCont=Math.Max(R(96),browserContinue.CompactWidth());
    int footSum=needRe+needCont;
    int wRe=footSum<=footAvail?needRe+(footAvail-footSum)/2:Math.Max(1,footAvail*needRe/footSum);
    int wCont=Math.Max(1,footAvail-wRe);
    browserRecheck.Bounds=new Rectangle(left,footer,wRe,R(BottomH));
    browserContinue.Bounds=new Rectangle(left+wRe+R(8),footer,wCont,R(BottomH));
    return footer-scroll.Y+R(BottomH+8);
   }
   int prevW=browserPanel.ClientSize.Width;
   int needH=LayoutOnce();
   Size wantMin=needH>browserPanel.ClientSize.Height?new Size(0,needH):Size.Empty;
   if(browserPanel.AutoScrollMinSize!=wantMin)browserPanel.AutoScrollMinSize=wantMin;
   if(browserPanel.ClientSize.Width!=prevW){
    needH=LayoutOnce();
    Size wantMin2=needH>browserPanel.ClientSize.Height?new Size(0,needH):Size.Empty;
    if(browserPanel.AutoScrollMinSize!=wantMin2)browserPanel.AutoScrollMinSize=wantMin2;
   }
  }

  // Background check of the saved browser so the main "Браузер" tile reflects honest Verified / Pending / Configured state.
  async Task RefreshSavedBrowserStatusAsync(){
   if(IsDisposed||browserPanel?.Visible==true)return;
   int proof=++browserProofSerial;
   string chosen=settings.Browser;var env=browserUi.Environment;
   if(string.IsNullOrEmpty(chosen)||chosen==BrowserCatalog.OtherId){
    browserEvaluatedStatus=null;browserPendingRestart=false;browserBuiltInVpnActive=false;
    try{browserInjectStatus=browserUi.InspectInjectStatus();}catch{browserInjectStatus=new BrowserInjectStatus();}
    UpdateButtons();
    return;
   }
   try{
    var res=await OffUi(()=>{
     var found=BrowserCatalog.Detect(env);
     var saved=found.FirstOrDefault(b=>string.Equals(b.Id,chosen,StringComparison.OrdinalIgnoreCase));
     var inj=browserUi.InspectInjectStatus();
     if(saved==null)return (Verdict:(BrowserVerdict)null,Inject:inj);
     return (Verdict:BrowserCatalog.Evaluate(saved,env),Inject:inj);
    });
    if(IsDisposed||proof!=browserProofSerial||settings.Browser!=chosen)return;
    browserEvaluatedId=chosen;
    browserInjectStatus=res.Inject??new BrowserInjectStatus();
    browserEvaluatedStatus=res.Verdict?.Status;
    browserBuiltInVpnActive=res.Verdict?.BuiltInVpnActive==true;
    browserPendingRestart=browserInjectStatus.PendingRestartBrowserIds.Contains(chosen,StringComparer.OrdinalIgnoreCase);
   }catch{
    if(IsDisposed||proof!=browserProofSerial||settings.Browser!=chosen)return;
    browserEvaluatedId=null;browserEvaluatedStatus=null;
   }
   UpdateButtons();
  }

  // «+ Браузер»: ask which browser first. true = continue with the scope, false = the user backed out.
  async Task<bool> AskBrowserAsync(){
   var ready=new TaskCompletionSource<bool>();browserWork=ready.Task;
   try{
   int tabAtStart=nav.Selected;
   string chosen=settings.Browser;var env=browserUi.Environment;
   if(chosen==BrowserCatalog.OtherId){browserEvaluatedStatus=null;browserPendingRestart=false;browserBuiltInVpnActive=false;return true;}
   if(!string.IsNullOrEmpty(chosen)){
    int proof=++browserProofSerial;
    var check=await OffUi(()=>{
     var saved=BrowserCatalog.Detect(env).FirstOrDefault(b=>string.Equals(b.Id,chosen,StringComparison.OrdinalIgnoreCase));
     var inj=browserUi.InspectInjectStatus();
     if(saved==null)return (Follows:false,Verdict:(BrowserVerdict)null,PendingRestart:false,Inject:inj);
     var v=BrowserCatalog.Evaluate(saved,env);
     bool pr=inj.PendingRestartBrowserIds.Contains(saved.Id,StringComparer.OrdinalIgnoreCase);
     return (Follows:v.Status==BypassStatus.Follows&&!v.BuiltInVpnActive&&!pr,Verdict:v,PendingRestart:pr,Inject:inj);
    });
    if(IsDisposed||exiting||nav.Selected!=tabAtStart||proof!=browserProofSerial||settings.Browser!=chosen)return false;
    browserEvaluatedId=chosen;
    browserInjectStatus=check.Inject??new BrowserInjectStatus();
    browserEvaluatedStatus=check.Verdict?.Status;
    browserBuiltInVpnActive=check.Verdict?.BuiltInVpnActive==true;
    browserPendingRestart=check.PendingRestart;
    if(check.Follows&&BrowserConfirmed){UpdateScopeTiles();return true;}
   }
   // Missing/unconfirmed/bypassing browsers need a useful decision; simply viewing
   // Settings never gets here. An unchanged verified choice does not open a picker.
   var decision=new TaskCompletionSource<bool>();browserTcs=decision;ShowBrowserPanel(true);
   _=browserWork.ContinueWith(t=>{_=t.Exception;ready.TrySetResult(true);},System.Threading.CancellationToken.None,TaskContinuationOptions.ExecuteSynchronously,TaskScheduler.Default);
   return await decision.Task;
   }finally{ready.TrySetResult(true);}
  }
  static string BrowserText(string ru,string en)=>L.Has(ru)?L.T(ru):(L.En?en:ru);
  void UpdateBrowserNote(){
   string mechHint=null;
   if(browserInfo!=null&&BrowserPolicyInjector.CanInject(browserInfo)&&browserVerdict!=null&&browserVerdict.Status!=BypassStatus.Follows&&!browserBuiltInVpnActive){
    var m=BrowserPolicyInjector.MechanismFor(browserInfo);
    if(m==BrowserInjectMechanism.ChromiumRegistry)
     mechHint=BrowserText("Автонастройка задаёт временную политику. Может потребоваться перезапуск браузера.","Auto-configure sets a temporary policy. You may need to restart the browser.");
    else if(m==BrowserInjectMechanism.FirefoxRegistry||m==BrowserInjectMechanism.GeckoPoliciesJson)
     mechHint=BrowserText("Автонастройка исключит только домены Google из DoH Firefox (потребуется перезапуск браузера).","Auto-configure excludes only Google domains from Firefox DoH (browser restart required).");
    else if(m==BrowserInjectMechanism.OperaLocalState)
     mechHint=BrowserText("Закройте "+browserInfo.Name+" для автоматической настройки Local State, либо отключите DoH в opera://settings/?search=dns.","Close "+browserInfo.Name+" to auto-configure Local State, or disable DoH in opera://settings/?search=dns.");
   }
   string sharedHint=null;
   if(browserInfo!=null&&!string.IsNullOrEmpty(browserInfo.PolicyKey)){
    var shared=browsers.Where(b=>!string.Equals(b.Id,browserInfo.Id,StringComparison.OrdinalIgnoreCase)&&string.Equals(b.PolicyKey,browserInfo.PolicyKey,StringComparison.OrdinalIgnoreCase)).ToList();
    if(shared.Count>0)sharedHint=BrowserText("Общая политика с "+string.Join(", ",shared.Select(b=>b.Name))+": применение и откат затрагивают общий ключ этого браузера.","Shared policy with "+string.Join(", ",shared.Select(b=>b.Name))+": apply and rollback affect this browser's shared key.");
   }
   void SetNoteTone(bool warnTone){
    browserNote.CardFill=warnTone?Theme.StatusWarnBg:Color.Transparent;
    browserNote.CardBorder=warnTone?Theme.Mix(Theme.StatusWarnBg,Theme.Amber,0.28f):Color.Transparent;
    browserNote.Invalidate();
   }
   if(browserBuiltInVpnActive){
    string vpnName=browserVerdict?.BuiltInVpnName??(L.En?"Built-in VPN":"Встроенный VPN");
    browserNote.ForeColor=Theme.Amber;
    browserNote.BackColor=Color.Transparent;
    SetNoteTone(true);
    browserNote.Text=BrowserText("Внимание: включён встроенный VPN браузера ("+vpnName+"). Он полностью обходит DNS-мост — отключите его в настройках браузера.","Warning: built-in browser VPN ("+vpnName+") is active. It bypasses the DNS bridge completely — disable it in browser settings.");
   }else if(!string.IsNullOrEmpty(browserInjectFeedback)){
    bool warnTone=browserInjectFeedbackError||(browserPendingRestart&&!browserInjectFeedbackNeutral);
    browserNote.ForeColor=warnTone?Theme.Amber:(browserInjectFeedbackNeutral?Theme.Muted:Theme.Green);
    browserNote.BackColor=Color.Transparent;
    SetNoteTone(warnTone);
    browserNote.Text=browserInjectFeedback;
   }else if(browserPendingRestart){
    browserNote.ForeColor=Theme.Amber;
    browserNote.BackColor=Color.Transparent;
    SetNoteTone(true);
    browserNote.Text=BrowserText("Политика DNS применена. Перезапустите браузер, чтобы настройки вступили в силу.","DNS policy applied. Restart the browser for settings to take effect.");
   }else if(browserBypasses){
    string warn=!string.IsNullOrEmpty(mechHint)
     ?BrowserText("«Безопасный DNS» обходит мост Windows (NRPT). "+mechHint,"Secure DNS bypasses Windows NRPT. "+mechHint)
     :(browserForScope
      ?BrowserText("Внимание: при включённом «Безопасном DNS» браузер обходит правила Windows (NRPT) — профиль «Браузер» не сработает, пока он не отключён или не переключён на DNS системы.","Warning: while Secure DNS is active, the browser bypasses Windows NRPT rules — the Browser profile will not take effect until it is disabled or switched to OS DNS.")
      :BrowserText("Внимание: при включённом «Безопасном DNS» браузер обходит правила Windows (NRPT). Отключите его или выберите DNS системы в настройках браузера.","Warning: while Secure DNS is active, the browser bypasses Windows NRPT rules. Disable it or switch to OS DNS in browser settings."));
    browserNote.ForeColor=Theme.Amber;
    browserNote.BackColor=Color.Transparent;
    SetNoteTone(true);
    if(!string.IsNullOrEmpty(sharedHint))warn+=" "+sharedHint;
    browserNote.Text=browserWarned?warn+" "+L.T("Мост подключится заново: один запрос Windows. Если не получится, прежний мост останется."):warn;
   }else{
    browserNote.ForeColor=Theme.Muted;
    browserNote.BackColor=Color.Transparent;
    SetNoteTone(false);
    string parts=browserWarned?L.T("Мост подключится заново: один запрос Windows. Если не получится, прежний мост останется."):"";
    if(!string.IsNullOrEmpty(mechHint)&&browserForScope)parts=string.IsNullOrEmpty(parts)?mechHint:parts+" "+mechHint;
    if(!string.IsNullOrEmpty(sharedHint))parts=string.IsNullOrEmpty(parts)?sharedHint:parts+" "+sharedHint;
    browserNote.Text=parts;
   }
   bool showNote=!string.IsNullOrEmpty(browserNote.Text);
   browserNote.Visible=showNote;
  }
  void ShowBrowserPanel(bool forScope){
   if(detailsPanel!=null)detailsPanel.Visible=false;
   browserForScope=forScope;browserWarned=forScope&&needsRestore&&isActive;browserBypasses=false;browserInjectFeedback=null;browserInjectFeedbackError=false;browserInjectFeedbackNeutral=false;
   UpdateBrowserNote();
   browserOpen.SetFill(Theme.Soft);browserContinue.SetFill(Theme.Accent);
   browserContinue.Text=forScope?L.T("Продолжить"):L.T("Готово");
   float sc=LayoutScale;
   browserPanel.Bounds=new Rectangle((int)Math.Round(14*sc),(int)Math.Round(10*sc),(int)Math.Round((W-28)*sc),(int)Math.Round((PageBottom-20)*sc));
   LayoutBrowserPanel();
   if(!browserOpen.IsHandleCreated)_=browserOpen.Handle;
   if(!browserInject.IsHandleCreated)_=browserInject.Handle;
   if(!browserInjectAll.IsHandleCreated)_=browserInjectAll.Handle;
   if(!browserRollback.IsHandleCreated)_=browserRollback.Handle;
   browserPanel.AutoScrollPosition=Point.Empty;browserPanel.Visible=true;browserPanel.BringToFront();FitServiceViewport();EnterOverlayFocus(browserBack);
   browserWork=LoadBrowsersAsync();
  }
  void CloseBrowserPanel(bool ok){
   if(browserPanel==null||!browserPanel.Visible&&browserTcs==null)return;
   bool selectionChanged=false;
   if(ok&&browserForScope&&browserList.SelectedId!=null&&settings.Browser!=browserList.SelectedId){settings.Browser=browserList.SelectedId;if(windowSession.Interactive)SaveSettings();UpdateBrowserRow();selectionChanged=true;}
   browserPanel.Visible=false;browserSerial++;LeaveOverlayFocus();
   if((!ok&&browserForScope)||selectionChanged||(!browserForScope&&!string.Equals(browserEvaluatedId,settings.Browser,StringComparison.OrdinalIgnoreCase))){browserEvaluatedId=null;_=RefreshSavedBrowserStatusAsync();}
   UpdateButtons();
   var t=browserTcs;browserTcs=null;t?.TrySetResult(ok);
  }
  // The language changed while the panel is open: its own texts are written again.
  void RelabelBrowserPanel(){
   if(verdictFn!=null)verdictLine.Show(verdictLine.Tone,verdictFn());
   if(browserList.Items.Count>0&&browserList.Items[browserList.Items.Count-1].Id==BrowserCatalog.OtherId){browserList.Items[browserList.Items.Count-1].Name=L.T("Другой / не знаю");browserList.Invalidate();}
   browserInject.Text=L.T("Автонастройка");
   browserInjectAll.Text=L.T("Все браузеры");
   browserRollback.Text=L.T("Откатить политику");
   UpdateBrowserNote();
   LayoutBrowserPanel();
  }

  // Reads on a pool thread; the result arrives on the window's thread by an explicit hand-over, so the code after the "await" may touch controls even where the
  // thread has no WinForms SynchronizationContext (a render run and the self-test have no Application.Run).
  Task<T> OffUi<T>(Func<T> work){
   var tcs=new TaskCompletionSource<T>();
   Task.Run(work).ContinueWith(t=>{
    Action done=()=>{if(t.IsFaulted)tcs.TrySetException(t.Exception.InnerException);else if(t.IsCanceled)tcs.TrySetCanceled();else tcs.TrySetResult(t.Result);};
    try{if(IsHandleCreated&&!IsDisposed)BeginInvoke(done);else done();}catch{done();}
   },TaskScheduler.Default);
   return tcs.Task;
  }
  // Finds the installed browsers (a read of the registry), fills the list, selects the remembered one and checks it.
  async Task LoadBrowsersAsync(){
   int serial=++browserSerial;var env=browserUi.Environment;
   browserList.Enabled=false;browserBypasses=false;browserBuiltInVpnActive=false;browserPendingRestart=false;browserVerdict=null;
   UpdateBrowserNote();browserOpen.SetFill(Theme.Soft);browserContinue.SetFill(Theme.Accent);Verdict(Theme.Muted,()=>L.T("Ищу браузеры…"));
   browserInject.Visible=browserInjectAll.Visible=browserRollback.Visible=browserOpen.Visible=false;UpdateBrowserButtons();
   List<BrowserInfo> found;List<BrowserInfo> allFound;List<Bitmap> icons;BrowserInjectStatus injSt;
   try{
    var r=await OffUi(()=>{
     var f=BrowserCatalog.Detect(env);var shown=f.Take(BrowserMaxShown).ToList();
     string keep=settings.Browser;if(!string.IsNullOrEmpty(keep)&&shown.All(b=>b.Id!=keep)){var s=f.FirstOrDefault(b=>b.Id==keep);if(s!=null&&shown.Count>0)shown[shown.Count-1]=s;}
     var st=browserUi.InspectInjectStatus();
     return (f,shown,shown.Select(b=>browserUi.LoadIcon(b.Exe)).ToList(),st);
    });
    allFound=r.Item1;found=r.shown;icons=r.Item3;injSt=r.st??new BrowserInjectStatus();
   }catch{allFound=new List<BrowserInfo>();found=new List<BrowserInfo>();icons=new List<Bitmap>();injSt=new BrowserInjectStatus();}
   if(serial!=browserSerial||IsDisposed){foreach(var ic in icons)ic?.Dispose();return;}
   browsers=allFound;browserInjectStatus=injSt;browserList.Enabled=true;
   foreach(var old in browserList.Items)old.Icon?.Dispose();
   browserList.Items.Clear();
   for(int i=0;i<found.Count;i++)browserList.Items.Add(new BrowserList.Item{Id=found[i].Id,Name=found[i].Name,Icon=icons[i],IsDefault=found[i].IsDefault});
   browserList.Items.Add(new BrowserList.Item{Id=BrowserCatalog.OtherId,Name=L.T("Другой / не знаю")});
   browserList.SelectedIndex=browserList.Items.FindIndex(i=>i.Id==settings.Browser);LayoutBrowserPanel();
   browserList.Invalidate();
   await EvaluateBrowserAsync();
  }
  async Task EvaluateBrowserAsync(){
   ++browserProofSerial;browserEvaluatedId=null;
   int serial=++browserSerial;int i=browserList.SelectedIndex;
   if(i<0){
    browserInfo=null;browserVerdict=null;browserBypasses=false;browserBuiltInVpnActive=false;browserPendingRestart=false;
    UpdateBrowserNote();browserOpen.SetFill(Theme.Soft);browserContinue.SetFill(Theme.Accent);
    Verdict(Theme.Muted,()=>L.T("Выберите браузер — проверю, обходит ли он мост"));
    browserInject.Visible=browserInjectAll.Visible=browserRollback.Visible=browserOpen.Visible=false;
    LayoutBrowserPanel();UpdateBrowserButtons();return;
   }
   var item=browserList.Items[i];var info=browsers.FirstOrDefault(b=>b.Id==item.Id);var env=browserUi.Environment;
   if(!browserForScope&&settings.Browser!=item.Id){settings.Browser=item.Id;if(windowSession.Interactive)SaveSettings();UpdateBrowserRow();}
   var eval=await OffUi(()=>{
    var v=info==null?new BrowserVerdict{Status=BypassStatus.Unknown,Code="OTHER"}:BrowserCatalog.Evaluate(info,env);
    var st=browserUi.InspectInjectStatus();
    return (Verdict:v,Inject:st);
   });
   if(serial!=browserSerial||IsDisposed||!browserPanel.Visible)return;
   browserInfo=info;browserVerdict=eval.Verdict;browserInjectStatus=eval.Inject??new BrowserInjectStatus();
   browserEvaluatedId=item.Id;
   browserEvaluatedStatus=info==null?(BypassStatus?)null:eval.Verdict.Status;
   browserBuiltInVpnActive=eval.Verdict.BuiltInVpnActive;
   browserPendingRestart=info!=null&&browserInjectStatus.PendingRestartBrowserIds.Contains(info.Id,StringComparer.OrdinalIgnoreCase);
   string bState=eval.Verdict.BuiltInVpnActive?L.T("включён встроенный VPN"):eval.Verdict.Status==BypassStatus.Bypasses?L.T("обходит DNS Windows"):eval.Verdict.Status==BypassStatus.Follows?L.T("использует DNS Windows"):L.T("не проверен");
   LogEvent(L.T("Браузер: ")+item.Name+" — "+bState,"Браузер для Google: "+item.Name+" — "+eval.Verdict.Status+" ("+eval.Verdict.Code+")");
   if(eval.Verdict.Status==BypassStatus.Bypasses)Log("ВНИМАНИЕ: "+item.Name+" обходит правила Windows (NRPT) ("+eval.Verdict.Code+").");
   ShowBrowserVerdict(info,eval.Verdict);UpdateBrowserButtons();UpdateScopeTiles();
  }
  void Verdict(Color tone,Func<string> text){verdictFn=text;verdictLine.Show(tone,text());}
  // One sentence: what the browser does with the bridge, and when that is not clear, why.
  void ShowBrowserVerdict(BrowserInfo info,BrowserVerdict v) {
   browserBypasses=v.Status==BypassStatus.Bypasses;
   if(v.BuiltInVpnActive){
    string vpnName=v.BuiltInVpnName??"VPN";
    Verdict(Theme.Amber,()=>L.F("Встроенный VPN ({0}) обходит мост",vpnName));
   }else if(browserInjectStatus.NeedsAttention){
    Verdict(Theme.Amber,()=>L.En?"Check browser policy and backup":"Проверьте политику браузера и резервную копию");
   }else if(browserPendingRestart){
    Verdict(Theme.Amber,()=>L.T("Политика записана — перезапустите браузер"));
   }else{
    switch(v.Status){
     case BypassStatus.Follows:{
      bool split=v.ExcludedDomainsCoverGoogle;
      Verdict(Theme.Green,()=>split?L.T("Google в браузере пойдёт через мост (DoH сохранён для прочих сайтов)"):L.T("Google в браузере пойдёт через мост"));
      break;
     }
     case BypassStatus.Bypasses:{
      bool pol=v.ByPolicy;
      Verdict(Theme.Amber,()=>pol?L.T("«Безопасный DNS» задан политикой и обходит мост"):L.T("Свой «Безопасный DNS» браузера обходит мост"));
      break;
     }
     default:{string code=v.Code;Verdict(Theme.Muted,()=>UnknownLine(code));break;}
    }
   }
   bool canInjectThis=info!=null&&BrowserPolicyInjector.CanInject(info)&&!v.BuiltInVpnActive&&v.Status!=BypassStatus.Follows&&!v.ByPolicy;
   bool appliedThis=info!=null&&browserInjectStatus.AppliedBrowserIds.Contains(info.Id,StringComparer.OrdinalIgnoreCase);
   int injectableCount=browsers.Count(BrowserPolicyInjector.CanInject);
   browserInject.Visible=canInjectThis;
   browserInjectAll.Visible=canInjectThis&&injectableCount>1;
   browserRollback.Visible=appliedThis||browserInjectStatus.AnyActive||browserInjectStatus.HasMachineBackup||browserInjectStatus.HasUserBackup;
   browserRollback.Text=appliedThis?L.F("Откатить политику: {0}",info.Name):L.T("Откатить политику");
   browserOpen.Visible=v.Status!=BypassStatus.Follows&&BrowserCatalog.CanOpenSettings(info,browserUi.Environment);
   browserInject.SetFill(Theme.Accent);
   browserOpen.SetFill(browserBypasses&&!browserInject.Visible&&browserOpen.Visible?Theme.Accent:Theme.Raised);
   browserContinue.SetFill(browserBypasses&&browserForScope?Theme.Raised:Theme.Accent);
   UpdateBrowserNote();
   LayoutBrowserPanel();
  }
  static string UnknownLine(string code){
   switch(code){
    case "NO_PROFILE":return L.T("Не удалось определить: файл настроек не найден");
    case "DEFAULT_UNKNOWN":return L.T("Не удалось определить: Firefox мог включить DoH сам");
    case "SECURE_NO_TEMPLATES":return L.T("Не удалось определить: безопасный DNS без адреса");
    case "NOT_VERIFIED":return L.T("Не удалось определить: надёжной проверки нет");
    case "OTHER":return L.T("Проверьте «Безопасный DNS» в своём браузере");
    default:return L.T("Не удалось определить: браузер не проверяется");
   }
  }
  void UpdateBrowserButtons(){
   bool idle=!browserInjectBusy;
   browserList.Enabled=idle;
   browserBack.Enabled=idle;
   browserContinue.Enabled=idle&&browserList.SelectedIndex>=0;
   browserRecheck.Enabled=idle;
   browserInject.Enabled=idle;
   browserInjectAll.Enabled=idle;
   browserRollback.Enabled=idle;
   browserOpen.Enabled=idle;
  }

  async Task ApplyBrowserInjectAsync(bool allDetected){
   if(browserInjectBusy||IsDisposed)return;
   var targets=allDetected?browsers.Where(BrowserPolicyInjector.CanInject).Select(b=>b.Id).ToArray()
    :(browserInfo!=null&&BrowserPolicyInjector.CanInject(browserInfo)?new[]{browserInfo.Id}:Array.Empty<string>());
   if(targets.Length==0)return;
   await ApplyBrowserInjectTargetsAsync(targets);
  }
  async Task ApplyBrowserInjectTargetsAsync(string[] targets){
   if(browserInjectBusy||IsDisposed)return;
   if(targets==null||targets.Length==0)return;
   browserInjectBusy=true;browserInjectFeedback=null;browserInjectFeedbackError=false;browserInjectFeedbackNeutral=false;UpdateBrowserButtons();
   try{
    var res=await browserUi.InjectAsync(targets,quicCompat:false,firefoxDirect:false,lifeCts.Token);
    if(IsDisposed)return;
    string code=res?.Code??"ENGINE_ERROR";
    LogEvent(L.T("Настройка браузера: ")+CodeTable.Lookup(code).Title,"BrowserInject("+string.Join(",",targets)+"): "+code+" "+(res?.Detail??""),res?.Ok==true?"OK":"ERR");
    var feedback=FormatBrowserInjectFeedback(res,targets,L.En);
    browserInjectFeedback=feedback.Text;
    browserInjectFeedbackError=feedback.Error;
    browserInjectFeedbackNeutral=feedback.Neutral;
    if(res?.Ok==true&&!res.IsNoChangeSuccess&&res.RequiresRestart)browserPendingRestart=true;
   }catch(OperationCanceledException){}
   catch(Exception ex){if(!IsDisposed){Log("BrowserInject error: "+ex.Message);browserInjectFeedbackError=true;browserInjectFeedbackNeutral=false;browserInjectFeedback=ex.Message;}}
   finally{
    browserInjectBusy=false;
    if(!IsDisposed){UpdateBrowserButtons();await EvaluateBrowserAsync();}
   }
  }
  internal static (string Text,bool Error,bool Neutral) FormatBrowserInjectFeedback(BrowserInjectResult res,string[] requestedTargets,bool english) {
   string T(string ru,string en)=>english?en:ru;
   string[] Clean(string[] ids)=>(ids??Array.Empty<string>()).Where(id=>!string.IsNullOrWhiteSpace(id)).Distinct(StringComparer.OrdinalIgnoreCase).ToArray();
   var requested=Clean(requestedTargets);
   var applied=Clean(res?.AppliedBrowserIds);
   string Names(string[] ids)=>string.Join(", ",ids.Select(BrowserCatalog.NameOf));
   string requestedNames=requested.Length>0?Names(requested):T("выбранные браузеры","the selected browsers");
   if(res!=null&&res.Ok&&applied.Length==0){
    string text=T($"Изменений не потребовалось: {requestedNames} уже используют нужные настройки DNS. Проверьте DNS в браузере; перезапустите его, если настройки ещё не применились.",
                  $"No changes were needed: {requestedNames} already use the required DNS settings. Check DNS in the browser; restart it if the settings have not taken effect yet.");
    return (text,false,true);
   }
   if(res!=null&&!res.Ok&&applied.Length>0){
    var remaining=requested.Where(id=>!applied.Contains(id,StringComparer.OrdinalIgnoreCase)).ToArray();
    var closeIds=Clean(res.CloseRequiredBrowserIds);
    string remainingNames=remaining.Length>0?Names(remaining):(closeIds.Length>0?Names(closeIds):T("оставшиеся браузеры","the remaining browsers"));
    string code=res.Code??"";
    string action;
    if(code=="BROWSER_INJECT_CLOSE_REQUIRED")
     action=T($"Закройте {remainingNames} и повторите «Автонастройку». Уже изменённые браузеры можно вернуть кнопкой «Откатить политику».",
              $"Close {remainingNames} and click Auto-configure again. Use Roll back policy to revert the browsers already changed.");
    else if(code=="BROWSER_POLICY_FOREIGN_CONFLICT")
     action=T($"Устраните конфликт политики для {remainingNames} и повторите. Уже изменённые браузеры можно вернуть кнопкой «Откатить политику».",
              $"Resolve the policy conflict for {remainingNames} and retry. Use Roll back policy to revert the browsers already changed.");
    else if(code=="UAC_CANCELLED")
     action=T($"Повторите и подтвердите запрос Windows для {remainingNames}. Уже изменённые браузеры можно вернуть кнопкой «Откатить политику».",
              $"Retry and confirm the Windows prompt for {remainingNames}. Use Roll back policy to revert the browsers already changed.");
    else
     action=T($"Устраните ошибку для {remainingNames} и повторите «Автонастройку»; уже изменённые браузеры можно вернуть кнопкой «Откатить политику».",
              $"Resolve the error for {remainingNames} and click Auto-configure again; use Roll back policy to revert the browsers already changed.");
    string text=T($"Настроено частично. Изменено: {Names(applied)}. Осталось настроить: {remainingNames}. ",
                  $"Partially configured. Changed: {Names(applied)}. Still to configure: {remainingNames}. ")+action;
    return (text,true,false);
   }
   if(res!=null&&res.Ok){
    var restart=Clean(res.RestartRequiredBrowserIds);
    string appliedNames=Names(applied);
    string restartNames=restart.Length>0?Names(restart):appliedNames;
    string text=res.RequiresRestart
     ?T($"Политика записана для: {appliedNames}. Перезапустите: {restartNames}. После перезапуска проверьте DNS в браузере.",
        $"Policy written for: {appliedNames}. Restart: {restartNames}. Check DNS in the browser after restart.")
     :T($"Политика записана для: {appliedNames}. Проверьте DNS в браузере; при необходимости перезапустите его и обновите вкладку (Ctrl+F5).",
        $"Policy written for: {appliedNames}. Check DNS in the browser; restart it if needed and refresh the tab (Ctrl+F5).");
    return (text,false,false);
   }
   string failCode=res?.Code??"ENGINE_ERROR";
   if(failCode=="BROWSER_INJECT_CLOSE_REQUIRED"){
    var close=Clean(res?.CloseRequiredBrowserIds);
    string closeNames=close.Length>0?Names(close):requestedNames;
    return (T($"Закройте {closeNames} и нажмите «Автонастройку» снова, либо отключите DoH в opera://settings/?search=dns. Подтверждённых изменений нет.",
             $"Close {closeNames} and click Auto-configure again, or disable DoH in opera://settings/?search=dns. No confirmed changes were made."),true,false);
   }
   if(failCode=="BROWSER_POLICY_FOREIGN_CONFLICT")
    return (T($"Обнаружена чужая корпоративная политика браузера для {requestedNames} — AGDNS не перезаписывает её и не вносит подтверждённых изменений. Устраните конфликт политики и повторите.",
             $"Foreign browser enterprise policy detected for {requestedNames} — AGDNS left it untouched and made no confirmed changes. Resolve the policy conflict and retry."),true,false);
   if(failCode=="UAC_CANCELLED")
    return (T($"Запрос Windows отклонён, изменений нет. Повторите «Автонастройку» для {requestedNames} и подтвердите запрос.",
             $"The Windows prompt was declined; nothing changed. Click Auto-configure for {requestedNames} again and confirm the prompt."),true,false);
   var info=CodeTable.Lookup(failCode);
   return (T($"Не удалось настроить {requestedNames}. {info.Text} {info.Action} Подтверждённых изменений нет.",
             $"Could not configure {requestedNames}. {info.Text} {info.Action} No confirmed changes were made."),true,false);
  }

  internal static string BrowserRollbackScopeId(string selectedId,System.Collections.Generic.IEnumerable<string> appliedIds)=>!string.IsNullOrEmpty(selectedId)&&appliedIds!=null&&appliedIds.Contains(selectedId,StringComparer.OrdinalIgnoreCase)?selectedId:null;
  internal static string FormatBrowserRollbackFeedback(BrowserInjectResult res,string onlyId,string selectedName,bool english) {
   string code=res?.Code??"ENGINE_ERROR";
   if(res?.Ok!=true)return CodeTable.Lookup(code).Text;
   const string sharedMarker=":SHARED_POLICY_RETAINED_FOR_";
   var retained=res.DriftedKeysRetained??Array.Empty<string>();
   if(retained.Length>0){
    var sharedNames=retained
     .Select(k=>{int ix=k.IndexOf(sharedMarker,StringComparison.OrdinalIgnoreCase);return ix>=0?k.Substring(ix+sharedMarker.Length):null;})
     .Where(id=>!string.IsNullOrWhiteSpace(id))
     .Select(BrowserCatalog.NameOf)
     .Distinct(StringComparer.OrdinalIgnoreCase)
     .ToArray();
    bool hasExternal=retained.Any(k=>k.IndexOf(sharedMarker,StringComparison.OrdinalIgnoreCase)<0);
    if(sharedNames.Length>0&&!hasExternal){
     string names=string.Join(", ",sharedNames);
     return english?"Rollback complete. Shared policy was retained for "+names+".":"Откат завершён. Общая политика сохранена для "+names+".";
    }
    if(sharedNames.Length>0&&hasExternal){
     string names=string.Join(", ",sharedNames);
     return english?"Rollback complete. Shared policy was retained for "+names+"; external changes were preserved.":"Откат завершён. Общая политика сохранена для "+names+"; сторонние изменения сохранены.";
    }
    return english?"Rollback complete. External changes were preserved.":"Откат завершён. Сторонние изменения сохранены.";
   }
   return onlyId!=null
    ?(english?"Policy for "+selectedName+" rolled back; other browser policies unchanged.":"Политика для "+selectedName+" откачена; политики других браузеров не изменены.")
    :(english?"Temporary AGDNS policies removed; browser settings restored.":"Временные политики AGDNS удалены; настройки браузера возвращены к исходным.");
  }
  async Task RollbackBrowserInjectAsync(){
   if(browserInjectBusy||IsDisposed)return;
   browserInjectBusy=true;browserInjectFeedback=null;browserInjectFeedbackError=false;browserInjectFeedbackNeutral=false;UpdateBrowserButtons();
   try{
    string onlyId=BrowserRollbackScopeId(browserInfo?.Id,browserInjectStatus.AppliedBrowserIds);
    var res=await browserUi.RollbackAsync(onlyId,lifeCts.Token);
    if(IsDisposed)return;
    string code=res?.Code??"ENGINE_ERROR";
    LogEvent(L.T("Откат браузера: ")+CodeTable.Lookup(code).Title,"BrowserRollback: "+code+" "+(res?.Detail??""),res?.Ok==true?"OK":"ERR");
    browserPendingRestart=false;
    browserInjectFeedbackError=res?.Ok!=true;
    browserInjectFeedbackNeutral=false;
    browserInjectFeedback=FormatBrowserRollbackFeedback(res,onlyId,browserInfo?.Name,L.En);
   }catch(OperationCanceledException){}
   catch(Exception ex){if(!IsDisposed){Log("BrowserRollback error: "+ex.Message);browserInjectFeedbackError=true;browserInjectFeedbackNeutral=false;browserInjectFeedback=ex.Message;}}
   finally{
    browserInjectBusy=false;
    if(!IsDisposed){UpdateBrowserButtons();await EvaluateBrowserAsync();}
   }
  }

  string serviceBrowserIdentity;
  Bitmap serviceBrowserIcon;
  void UpdateBrowserRow(){
   string chosenName=string.IsNullOrEmpty(settings.Browser)?L.T("Не выбран"):BrowserShortName;
   browserRow.Subtitle="";
   browserRow.RightValue=chosenName;
   if(settingsTip!=null)settingsTip.SetToolTip(browserRow,string.IsNullOrEmpty(settings.Browser)?L.T("Выберите браузер для проверки обхода DNS"):BrowserCatalog.NameOf(settings.Browser));
   scopeSel.Items=ScopeItems();
   if(serviceBrowserIdentity==settings.Browser)return;
   serviceBrowserIdentity=settings.Browser;serviceBrowserIcon?.Dispose();serviceBrowserIcon=null;scopeSel.BrowserIcon=null;
   try{
    var chosen=BrowserCatalog.Detect(browserUi.Environment).FirstOrDefault(b=>b.Id==settings.Browser);
    if(chosen!=null&&windowSession.Interactive)serviceBrowserIcon=browserUi.LoadIcon(chosen.Exe);
   }catch{}
   scopeSel.BrowserIcon=serviceBrowserIcon;scopeSel.Invalidate();
  }

  // The only thing the program starts here: the browser's own program with its settings address, when the user presses the button.
  void OpenBrowserSettings(){
   var info=browserInfo;if(info==null||!BrowserCatalog.CanOpenSettings(info,browserUi.Environment))return;
   Log("Открываю настройку браузера: "+info.Name);
   if(browserUi.IsElevated){Log("Окно запущено с правами администратора: браузер не запускаю, адрес настройки только копирую.");}
   else{
    try{browserUi.LaunchSettings(info);}
    catch(Exception e){Log("Не удалось открыть настройку браузера: "+e.Message);return;}
   }
   // Some browsers do not take an internal address (edge://, chrome://) from the command line; the address is also put on the clipboard for the address bar.
   if(!string.IsNullOrEmpty(info.SettingsUrl)){
    try{browserUi.CopySettingsAddress(info.SettingsUrl);}catch(Exception e){Log("Адрес не скопирован: "+e.Message);return;}
    Flash(browserOpen,L.T("Адрес скопирован: вставьте его в адресную строку"),3500);
   }
  }
 }
}
