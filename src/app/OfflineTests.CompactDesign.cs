using System;
using System.Collections.Generic;
using System.Drawing;
using System.Linq;
using System.Windows.Forms;

namespace AGDNS {
 public static partial class OfflineTests {
  static void RunCompactDesignTests(){
   // O4-01 tokens: measured WCAG contrast for the pairs that actually carry text and fills (goal >=4.5:1 text, >=3:1 non-text glyphs/focus).
   double Lum(Color c){double f(int v){double x=v/255.0;return x<=0.04045?x/12.92:Math.Pow((x+0.055)/1.055,2.4);}return 0.2126*f(c.R)+0.7152*f(c.G)+0.0722*f(c.B);}
   double Ratio(Color a,Color b){double la=Lum(a),lb=Lum(b);return (Math.Max(la,lb)+0.05)/(Math.Min(la,lb)+0.05);}
   string BadPairs(List<(string Name,Color Fg,Color Bg,double Min)> pairs){var bad=new List<string>();foreach(var p in pairs){double r=Ratio(p.Fg,p.Bg);if(r<p.Min)bad.Add(p.Name+"="+r.ToString("0.00"));}return string.Join("; ",bad);}
   string badText=BadPairs(new List<(string,Color,Color,double)>{
    ("Text/Card",Theme.Text,Theme.Card,4.5),("Text/Field",Theme.Text,Theme.Field,4.5),("Text/Raised",Theme.Text,Theme.Raised,4.5),
    ("TextSub/Card",Theme.TextSub,Theme.Card,4.5),("Muted/Card",Theme.Muted,Theme.Card,4.5),("MutedDim/Raised",Theme.MutedDim,Theme.Raised,4.5),
    ("HeaderVersion/Bg",Theme.HeaderVersion,Theme.Bg,4.5),("LogText/Field",Theme.LogText,Theme.Field,4.5)});
   Check(badText.Length==0,"O4-01 tokens: text pairs keep >=4.5:1 contrast "+badText);
   string badFill=BadPairs(new List<(string,Color,Color,double)>{
    ("ActionOn/Accent",Theme.ActionOn,Theme.Accent,4.5),("ActionOn/AccentHoverFill",Theme.ActionOn,Theme.AccentHoverFill,4.5),
    ("ActionOn/AccentHoverFillTop",Theme.ActionOn,Theme.Mix(Theme.AccentHoverFill,Color.White,.08f),4.5),
    ("ActionOn/AccentPressed",Theme.ActionOn,Theme.AccentPressed,4.5),
    ("ActionOn/GreenSolid",Theme.ActionOn,Theme.GreenSolid,4.5),("ActionOn/GreenSolidTop",Theme.ActionOn,Theme.Mix(Theme.GreenSolid,Color.White,.08f),4.5),
    ("ActionOn/Danger",Theme.ActionOn,Theme.Danger,4.5),("ActionOn/DangerHover",Theme.ActionOn,Theme.DangerHover,4.5),("ActionOn/DangerPressed",Theme.ActionOn,Theme.DangerPressed,4.5)});
   Check(badFill.Length==0,"O4-01 tokens: action fill pairs (incl. gradient top) keep >=4.5:1 "+badFill);
   string badStatus=BadPairs(new List<(string,Color,Color,double)>{
    ("StatusInfo/InfoBg",Theme.StatusInfo,Theme.StatusInfoBg,4.5),("Green/GoodBg",Theme.Green,Theme.StatusGoodBg,4.5),
    ("Amber/WarnBg",Theme.Amber,Theme.StatusWarnBg,4.5),("Red/ErrorBg",Theme.Red,Theme.StatusErrorBg,4.5)});
   Check(badStatus.Length==0,"O4-01 tokens: status ink on status bg keeps >=4.5:1 "+badStatus);
   string badNonText=BadPairs(new List<(string,Color,Color,double)>{
    ("Focus/Bg",Theme.Focus,Theme.Bg,3.0),("White/AmberSolidBadge",Color.White,Theme.AmberSolid,3.0)});
   Check(badNonText.Length==0,"O4-01 tokens: focus ring and badge glyph keep >=3:1 "+badNonText);
   var tokenFonts=new[]{Theme.FontStatus(),Theme.FontPageTitle(),Theme.FontSection(),Theme.FontBody(),Theme.FontBody(true),Theme.FontSupport(),Theme.FontSecondary(),Theme.FontMeta()};
   try{
    Check(EmbeddedFonts.Loaded,"O4-01 tokens: embedded AGDNS Sans font family (Regular/Medium/SemiBold/Italic) loads cleanly from resources");
    Check(tokenFonts.All(f=>f.FontFamily.Name.StartsWith("AGDNS Sans",StringComparison.OrdinalIgnoreCase)&&f.SizeInPoints>=8f),"O4-01 tokens: typography scale uses embedded AGDNS Sans at >=8pt");
   }finally{foreach(var f in tokenFonts)f.Dispose();}
   Check(Theme.FieldHeight>=36&&Theme.ContentInset>=12&&Theme.SectionGap>0&&Theme.RadiusCtrl>0,"O4-01 tokens: spacing scale keeps >=36 logical px action rows");
   using(var form=new MainForm(true)){
    form.Show();Application.DoEvents();
    Check(form.OffDesktopForTest,"test windows: a render/self-test window opens off the visible desktop, so the cursor and clicks of whoever uses the computer cannot reach it");
    Check(form.ProfileCardForTest,"profile card: metrics and timestamp are inside the selected provider, below services");
    Check(form.PrecisionHitRegionForTest,"compact main: visible brand mark and separate labelled action");
    var profile=form.PrecisionProfileForTest;
    var run=new BenchRun{StartedUtc=DateTime.UtcNow.AddMinutes(-3).ToString("O"),Results=new[]{new ProfileResult{Id=profile.Id,Template=profile.Template,Final=true,Attempts=6,Successes=5,MedianMs=17,P95Ms=41,SampleCount=5,WorstMs=41,TlsMs=-1}}};
    Check(form.PrecisionMetricsForTest(null).StartsWith(L.En?"Not measured":"Нет замера"),"precision metrics: missing measurements remain unknown");
    var text=form.PrecisionMetricsForTest(run);
    Check(text.Contains("17")&&text.Contains("41")&&text.Contains("TLS —")&&text.Contains("5/6")&&text.Contains("p95 41"),"precision metrics: median, p95, missing TLS and actual response counts");
    Check(text.Contains(L.En?"min ago":"мин назад"),"precision metrics: freshness is shown as the age of the measurement");
    var many=new BenchRun{StartedUtc=run.StartedUtc,Results=new[]{new ProfileResult{Id=profile.Id,Template=profile.Template,Final=true,Attempts=24,Successes=24,MedianMs=17,P95Ms=41,SampleCount=24,WorstMs=59,TlsMs=30,DomainsOk=true,Verdict="Good"}}};
    {var manyText=form.PrecisionMetricsForTest(many);Check(manyText.Contains("p95 41"),"precision metrics: the stored 95th percentile is labelled P95");}
    var dead=new BenchRun{StartedUtc=run.StartedUtc,Results=new[]{new ProfileResult{Id=profile.Id,Template=profile.Template,Final=true,Attempts=2,Successes=0,Verdict="Dead",Domains=new[]{new DomainResult{Host="a.example",Error="DNS_TIMEOUT_OR_UNREACHABLE"},new DomainResult{Host="b.example",Error="SKIPPED_ENDPOINT_DOWN"}}}}};
    text=form.PrecisionMetricsForTest(dead);
    Check(text.Contains("0/2")&&text.Contains(L.En?"no DoH answer":"нет ответа DoH")&&!text.Contains(L.En?"peak":"пик"),"precision metrics: a dead profile explains the failure and shows no latency");
    BenchRun Hist(int minutesAgo,int ok,long median,string template=null)=>new BenchRun{StartedUtc=DateTime.UtcNow.AddMinutes(-minutesAgo).ToString("O"),Results=new[]{new ProfileResult{Id=profile.Id,Template=template??profile.Template,Final=true,Attempts=6,Successes=ok,SampleCount=ok,WorstMs=ok>0?median:-1,MedianMs=ok>0?median:-1}}};
    var trend=form.PrecisionTrendForTest(new[]{Hist(50,6,40),Hist(40,0,0),Hist(30,6,55,"https://other.example/dns-query"),new BenchRun{StartedUtc=DateTime.UtcNow.AddMinutes(-20).ToString("O"),Synthetic=true,Results=new[]{new ProfileResult{Id=profile.Id,Template=profile.Template,Final=true,Attempts=6,Successes=6,MedianMs=1}}},Hist(10,6,60)});
    Check(trend.SequenceEqual(new long[]{40,-1,60}),"precision trend: only real runs of this exact profile, failures kept as gaps");
    form.PrecisionTrendForTest(new BenchRun[0]);
    run.StartedUtc=DateTime.UtcNow.AddHours(1).ToString("O");
    Check(form.PrecisionMetricsForTest(run).StartsWith(L.En?"Not measured":"Нет замера"),"precision metrics: future timestamps cannot become current measurements");
    run.StartedUtc=DateTime.UtcNow.ToString("O");run.Results[0].Template="https://other.example/dns-query";
    Check(form.PrecisionMetricsForTest(run).StartsWith(L.En?"Not measured":"Нет замера"),"precision metrics: a different provider template cannot supply the selected profile's metrics");
   }
   foreach(var display in new[]{(Width:640,Height:480,Dpi:96),(Width:600,Height:600,Dpi:192),(Width:2560,Height:1440,Dpi:192),(Width:3840,Height:2160,Dpi:288)}){
    using(var form=new MainForm(true)){
     form.Show();Application.DoEvents();UiSurfaceCheck.ChangeDpi(form,display.Dpi);
     form.FitWorkAreaForTest(new Rectangle(0,0,display.Width,display.Height));Application.DoEvents();
     Check(form.AdaptiveViewportForTest&&form.ProfileCardForTest&&form.AdaptiveActionsReachableForTest(),"adaptive display: "+display.Width+"x"+display.Height+" @ "+display.Dpi+" DPI keeps navigation visible and metrics inside the card without horizontal scrolling");
    }
   }
   // O4-01: compact reference 376x564 logical px at every supported scale in both languages; the primary
   // action stays reachable through the single vertical scroll body, navigation stays pinned, no h-scroll.
   bool compactEn0=L.En;
   try{
   foreach(bool english in new[]{false,true}){
    var tabNames=english?new[]{"Bridge","Test","Patch","Settings","Info"}:new[]{"Мост","Замер","Патч","Настройки","Инфо"};
    foreach(int dpi in new[]{96,120,144,168,192}){
     using(var form=new MainForm(true)){
      form.Show();Application.DoEvents();UiSurfaceCheck.ChangeDpi(form,dpi);Application.DoEvents();
      float k=dpi/96f;
      form.FitWorkAreaForTest(new Rectangle(0,0,(int)Math.Round(376*k),(int)Math.Round(564*k)));Application.DoEvents();
      form.ApplyLanguage(english);Application.DoEvents();
      Check(form.AdaptiveViewportForTest&&form.AdaptiveActionsReachableForTest(),"O4-01 compact: 376x564 logical keeps primary reachable at "+dpi+" DPI en="+english);
      var action=form.BridgeActionForTest;
      Check(action.AccessibleName==action.Text&&action.Text.Length>0,"O4-01 a11y: bridge action AccessibleName follows localized text en="+english+" dpi="+dpi);
      if(dpi==96){bool namesOk=true;for(int tab=0;tab<5;tab++){form.SelectTab(tab);Application.DoEvents();if(form.NavControl.AccessibleName!=tabNames[tab])namesOk=false;}Check(namesOk,"O4-01 a11y: nav AccessibleName is localized per tab en="+english);}
      if(dpi==96||dpi==192){form.SelectTab(0);form.SmokeState("conflict");Application.DoEvents();Check(form.AdaptiveActionsReachableForTest(),"O4-01 compact: primary stays reachable in conflict state at "+dpi+" DPI en="+english);}
     }
    }
   }
   }finally{L.En=compactEn0;}
   bool original=L.En;var problems=new List<string>();int renders=0;
   try{
    foreach(bool english in new[]{false,true}){
     L.En=english;
     using(var form=new MainForm(true)){
      form.WorkAreaForTest=()=>new Rectangle(0,0,2560,1440);
      form.Show();Application.DoEvents();
      int baselineGlyphHeight=0,baselineActionGlyphHeight=0;
      foreach(int dpi in new[]{96,120,144,168,192}){
       UiSurfaceCheck.ChangeDpi(form,dpi);Application.DoEvents();
       string at=(english?"en ":"ru ")+dpi;
       if(!form.FixedWindowForTest)problems.Add(at+" native frame/size constraints: size="+form.Size+" min="+form.MinimumSize+" max="+form.MaximumSize+" dpi="+form.DeviceDpi);
       var size=form.Size;
       form.Size=new Size(size.Width+200,size.Height+300);Application.DoEvents();
       form.SystemCommandForTest(0xF030);form.SystemCommandForTest(0xF000);Application.DoEvents();
       if(form.Size!=size||form.WindowState!=FormWindowState.Normal)problems.Add(at+" resizing/maximize accepted");
       form.SmokeState("idle");
       if(dpi==96||dpi==192){
        form.SelectTab(0);Application.DoEvents();
        var action=form.BridgeActionForTest;
        using var raster=new Bitmap(action.Width,action.Height);
        action.DrawToBitmap(raster,new Rectangle(Point.Empty,raster.Size));
        int top=action.Height,bottom=-1;
        for(int y=2;y<action.Height-2;y++)for(int x=action.Width/6;x<5*action.Width/6;x++){
         var pixel=raster.GetPixel(x,y);
         if(Math.Min(pixel.R,Math.Min(pixel.G,pixel.B))<=150)continue;
         top=Math.Min(top,y);bottom=Math.Max(bottom,y);
        }
        int glyphHeight=bottom-top+1;
        if(glyphHeight<=0)problems.Add(at+" missing primary action caption");
        if(dpi==96)baselineActionGlyphHeight=glyphHeight;
        if(dpi==192&&glyphHeight<baselineActionGlyphHeight*1.65f)problems.Add(at+" primary action glyphs did not scale with the window");
       }
       if(dpi<=144&&!form.CompactBodyForTest())problems.Add(at+" main actions require scrolling");
       for(int tab=0;tab<form.TabCount;tab++){
        form.SelectTab(tab);Application.DoEvents();
        if(form.PageTopUnits(tab)<0||form.ChromeBottomForTest<=0||form.NavControl.Bottom>form.ClientSize.Height)problems.Add(at+" chrome/nav overlap tab "+tab);
       }
       var table=form.BenchForTest;table.Rows.Clear();
       long[] values={1,11,111,1111,21,31};
       for(int i=0;i<values.Length;i++)table.Rows.Add(new BenchRow{Id="compact"+i,Name="Provider "+(i+1),Result=new ProfileResult{Final=true,Rank=i+1,Attempts=1,Availability=1,SampleCount=5,WorstMs=values[i],MedianMs=values[i],P95Ms=values[i],TlsMs=values[i],Verdict="Good"}});
       form.SelectTab(1);Application.DoEvents();
       using(var bitmap=new Bitmap(table.Width,table.Height)){
        table.DrawToBitmap(bitmap,new Rectangle(Point.Empty,bitmap.Size));renders++;
        float k=form.DeviceDpi/96f,rh=table.RowHeightPx;
        var rightEdges=new List<int>();var availabilityEdges=new List<int>();
        for(int row=0;row<table.Rows.Count;row++){
         int top=(int)Math.Ceiling(26*k+row*rh+4*k),bottom=(int)Math.Floor(26*k+(row+1)*rh-7*k);
         int edge=-1,glyphTop=bottom,glyphBottom=top-1;
         for(int y=top;y<bottom;y++)for(int x=(int)(234*k);x<(int)(290*k);x++){
          var pixel=bitmap.GetPixel(x,y);
          if(Math.Max(pixel.R,Math.Max(pixel.G,pixel.B))<=100)continue;
          edge=Math.Max(edge,x);glyphTop=Math.Min(glyphTop,y);glyphBottom=Math.Max(glyphBottom,y);
         }
         if(row==1){
          int glyphHeight=glyphBottom-glyphTop+1;
          if(dpi==96)baselineGlyphHeight=glyphHeight;
          if(dpi==192&&glyphHeight<baselineGlyphHeight*1.65f)problems.Add(at+" median glyphs did not scale with the window");
         }
         if(edge<0)problems.Add(at+" missing median row "+row);else rightEdges.Add(edge);
         edge=-1;for(int y=top;y<bottom;y++)for(int x=(int)(182*k);x<(int)(234*k);x++){var pixel=bitmap.GetPixel(x,y);if(Math.Max(pixel.R,Math.Max(pixel.G,pixel.B))>100)edge=Math.Max(edge,x);}
         if(edge<0)problems.Add(at+" missing availability row "+row);else availabilityEdges.Add(edge);
        }
        if(rightEdges.Count>0&&rightEdges.Max()-rightEdges.Min()>1)problems.Add(at+" median right edges drift");
        if(availabilityEdges.Count>0&&availabilityEdges.Max()-availabilityEdges.Min()>1)problems.Add(at+" availability right edges drift");
       }
      }
      UiSurfaceCheck.ChangeDpi(form,120);form.CaptionMinimizeForTest();Application.DoEvents();
      Check(form.WindowState==FormWindowState.Minimized,"compact chrome: minimize button works");
      form.ShowWindow();Application.DoEvents();Check(form.WindowState==FormWindowState.Normal&&form.FixedWindowForTest,"compact chrome: restore retains fixed size");
      form.CaptionCloseForTest();Application.DoEvents();Check(form.IsDisposed,"compact chrome: close uses the existing form lifecycle in the test window");
     }
    }
   }finally{L.En=original;}
   Check(problems.Count==0,"COMPACT_DESIGN: fixed borderless window, blocked resizing/maximize, visible primary actions, aligned numeric columns — "+renders+" renders"+(problems.Count==0?"":" — "+string.Join("; ",problems.Take(10))));
   double Light(Color c){double C(byte v){double n=v/255d;return n<=.04045?n/12.92:Math.Pow((n+.055)/1.055,2.4);}return .2126*C(c.R)+.7152*C(c.G)+.0722*C(c.B);}
   double Contrast(Color a,Color b)=>(Math.Max(Light(a),Light(b))+.05)/(Math.Min(Light(a),Light(b))+.05);
   Check(Contrast(Theme.Text,Theme.Bg)>=7&&Contrast(Theme.Muted,Theme.Card)>=4.5,"compact theme: tonal surfaces preserve text and muted contrast");
   // Typography DPI scaling & Beta copy consistency across dialogs/overlays (RU/EN, 96 -> 192 DPI).
   bool prevLang=L.En;
   try{
    L.En=false;Check(DoctorPresentation.NameOf(Doctor.IdPatcher)=="Патчер","doctor: IdPatcher localized in RU");
    L.En=true;Check(DoctorPresentation.NameOf(Doctor.IdPatcher)=="Patcher","doctor: IdPatcher localized in EN");
    L.En=false;
    using(var form=new MainForm(true)){
     form.Show();Application.DoEvents();
     form.OpenBetaForTest();
     var probs=new List<string>();
     foreach(bool en in new[]{false,true}){
      form.ApplyLanguage(en);
      foreach(bool betaOn in new[]{false,true}){
       form.BetaFeaturesToggleForTest.Checked=betaOn;
       foreach(int dpi in new[]{96,120,144,168,192}){
        UiSurfaceCheck.ChangeDpi(form,dpi);
        foreach(var p in form.BetaLayoutProblemsForTest())probs.Add((en?"en ":"ru ")+(betaOn?"on ":"off ")+dpi+": "+p);
       }
       if(!betaOn&&form.BetaProxyDirectVisibleForTest)probs.Add((en?"en ":"ru ")+"off: betaProxyDirectLabel must stay hidden while beta is disabled");
       if(betaOn&&!form.BetaProxyDirectVisibleForTest)probs.Add((en?"en ":"ru ")+"on: betaProxyDirectLabel must be visible without upstream or local DNS relay");
      }
      form.BetaFeaturesToggleForTest.Checked=false;
     }
     UiSurfaceCheck.ChangeDpi(form,96);
     Check(probs.Count==0,"ui-polish: Beta settings layout fits cleanly at 96-192 DPI RU/EN (OFF and ON)"+(probs.Count==0?"":" — "+string.Join("; ",probs.Take(6))));
    }
    var scan=new ConflictScanReport{Items=Array.Empty<ConflictItem>()};
    var upd=new UpdateCheckResult{State=UpdateState.UpdateAvailable,CurrentVersion="1.2.4",LatestVersion="1.2.5",ReleaseName="AGDNS 1.2.5",ReleaseNotes="### Notes\n- Test"};
    var dialogs=new (string Name,CompactDialog Dlg,Control Probe)[]{
     ("CustomProfilesForm",new CustomProfilesForm(System.IO.Path.Combine(System.IO.Path.GetTempPath(),"agdns-font-test-"+Guid.NewGuid().ToString("N")+".json")),null),
     ("ConflictResolveForm",new ConflictResolveForm(scan),null),
     ("ProviderConsentForm",new ProviderConsentForm("Title","Detail"),null),
     ("ReportPreviewForm",new ReportPreviewForm("Report body"),null),
     ("UpdateDetailsDialog",new UpdateDetailsDialog(upd,true),null),
     ("BetaWorkspaceForm",new BetaWorkspaceForm(new AppSettings{BetaFeaturesEnabled=true},null,null),null)
    };
    Control FirstText(Control root){
     foreach(Control c in root.Controls){
      if(c is Label l&&l.Font!=null&&l.Font.FontFamily.Name.StartsWith("AGDNS Sans",StringComparison.OrdinalIgnoreCase))return l;
      if(c.HasChildren){var n=FirstText(c);if(n!=null)return n;}
     }
     return null;
    }
    string FaceOf(Font f)=>f.FontFamily.Name.EndsWith("SemiBold",StringComparison.OrdinalIgnoreCase)?"SemiBold":f.FontFamily.Name.EndsWith("Medium",StringComparison.OrdinalIgnoreCase)?"Medium":f.Italic?"Italic":"Regular";
    float Px(Font f)=>f.Unit==GraphicsUnit.Pixel?f.Size:f.SizeInPoints*96f/72f;
    try{
     foreach(var (name,dlg,_) in dialogs){
      dlg.PrepareForCapture();dlg.Show();Application.DoEvents();
      var lbl=FirstText(dlg);
      Check(lbl!=null,"ui-polish: "+name+" contains AGDNS Sans label");
      if(lbl==null)continue;
      using(var g=dlg.CreateGraphics()){UiSurfaceCheck.VerifyEmbeddedFace(g,lbl.Font,FaceOf(lbl.Font));}
      Check(true,"ui-polish: "+name+" GDI font matches embedded "+FaceOf(lbl.Font));
      UiSurfaceCheck.ChangeDpi(dlg,96);Application.DoEvents();
      float px96=Px(lbl.Font);
      UiSurfaceCheck.ChangeDpi(dlg,192);Application.DoEvents();
      float px192=Px(lbl.Font);
      Check(px192>=px96*1.85f&&px192<=px96*2.15f,$"ui-polish: {name} scales AGDNS Sans linearly 96->192 DPI ({px96:0.0}px -> {px192:0.0}px)");
      dlg.Close();
     }
    }finally{
     foreach(var (_,dlg,_) in dialogs)if(!dlg.IsDisposed)dlg.Dispose();
    }
   }finally{L.En=prevLang;}
  }
 }
}
