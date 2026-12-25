using System;
using System.Collections.Generic;
using System.Drawing;
using System.IO;
using System.Linq;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;
using System.Windows.Forms;

namespace AGDNS {
 public sealed partial class MainForm {
  Panel logsPanel;
  Label logsTitle;
  readonly PillButton logsBackBtn=new PillButton();
  RoundPanel logCard;
  DarkVScrollBar logScroll;
  readonly System.Text.StringBuilder rawLogBuffer=new System.Text.StringBuilder();
  readonly ToolTip clearLogTip=Theme.CreateToolTip(8000);
  string lastLogMsg;DateTime lastLogUtc;int lastLogRepeat;
  Func<bool,string> reportMaskRegenerator;
  internal static string RedactLogSecrets(string text)=>SupportReport.ScrubSecretsOnly(text);
  partial void ConfigureDiagnosticTestDeadline(ref TimeSpan deadline);
  TimeSpan ReportWaitBudget(){var deadline=TimeSpan.FromSeconds(60);ConfigureDiagnosticTestDeadline(ref deadline);return deadline;}
  void BuildLogs(){
   logsPanel=new Panel{BackColor=Theme.Bg,Visible=false};
   logsPanel.HandleCreated+=(sender,__)=>{try{SetWindowTheme(((Control)sender).Handle,"DarkMode_Explorer",null);}catch{}};
   logsPanel.ClientSizeChanged+=(_,__)=>LayoutLogs();
   Controls.Add(logsPanel);

   logsTitle=MakeLabel(L.T("Логи"),Theme.Text,Theme.FontPageTitle(),new Rectangle(14,8,180,26),ContentAlignment.MiddleLeft);
   logsTitle.UseMnemonic=false;logsPanel.Controls.Add(logsTitle);
   Btn(logsPanel,logsBackBtn,L.T("Назад"),new Rectangle(W-14-88,6,88,28),Theme.Raised,()=>{logsPanel.Visible=false;LeaveOverlayFocus();});
   logsBackBtn.Icon=IconKind.Back;logsBackBtn.Font=Theme.FontSupport(true);logsBackBtn.ForeColor=Theme.Text;

   int pageH=PageBottom-HeaderH;int cw=W-28;
   var c=logCard=new RoundPanel{Bounds=new Rectangle(14,42,cw,pageH-68-86),Fill=Theme.Card,Border=Theme.Divider,Radius=Theme.RadiusCtrl};
   logsPanel.Controls.Add(c);
   logBox.AccessibleName=L.T("Логи");logBox.Multiline=true;logBox.ReadOnly=true;logBox.WordWrap=true;logBox.BorderStyle=BorderStyle.None;logBox.BackColor=Theme.Card;logBox.ForeColor=Theme.LogText;logBox.Font=Theme.FontMono(8.5f);logBox.DetectUrls=false;logBox.Bounds=new Rectangle(14,14,cw-28,pageH-68-86-28);c.Controls.Add(logBox);
   logScroll=DarkVScrollBar.Attach(logBox);logScroll.VisibleChanged+=(_,__)=>LayoutLogInner();logBox.HandleCreated+=(_,__)=>{SendMessage(logBox.Handle,0x00D3,(IntPtr)3,(IntPtr)((6<<16)|6));Theme.StyleConsole(logBox);Theme.AttachDarkEditMenu(logBox,true);logScroll?.SyncFromTarget();};c.Controls.Add(logScroll);
   diagBtn.Icon=IconKind.Server;copyBtn.Icon=IconKind.Copy;
   diagBtn.Font=copyBtn.Font=clearBtn.Font=reportBtn.Font=Theme.FontSupport(true);
   BtnAsync(logsPanel,diagBtn,L.T("Отчёт DNS"),new Rectangle(14,pageH-82,(cw-16)/3,32),Theme.Raised,async()=>{await Run("diagnose");});
   BtnAsync(logsPanel,reportBtn,L.T("Отчёт для поддержки"),new Rectangle(14+(cw+8)/2,pageH-42,(cw-8)/2,34),Theme.Raised,async()=>{await SupportReportAsync();});
   Btn(logsPanel,copyBtn,L.T("Копировать"),new Rectangle(14+(cw+8)/3,pageH-82,(cw-16)/3,32),Theme.Raised,()=>{string txt=rawLogBuffer.Length>0?rawLogBuffer.ToString():logBox.Text;if(txt.Length>0){if(TryCopyText(txt))Flash(copyBtn,L.T("Скопировано"));}else{Flash(copyBtn,L.T("Пусто"));}});
   Btn(logsPanel,clearBtn,L.T("Очистить"),new Rectangle(14+2*((cw+8)/3),pageH-82,cw-2*((cw+8)/3),32),Theme.Raised,()=>{logBox.Clear();rawLogBuffer.Clear();lastLogMsg=null;lastLogRepeat=0;});
   clearBtn.AccessibleDescription=L.T("Очищает только окно логов; журнал операций и состояние моста не затрагиваются.");
   clearLogTip.SetToolTip(clearBtn,clearBtn.AccessibleDescription);
   clearBtn.Disposed+=(_,__)=>clearLogTip.Dispose();
  }
  void ShowLogs(){
   if(logsPanel==null)return;
   if(diagnosticPanel!=null){doctorCts?.Cancel();diagnosticPanel.Visible=false;}
   logsPanel.Visible=true;FitLogs();LayoutLogs();logsPanel.BringToFront();EnterOverlayFocus(logsBackBtn);
  }
  void FitLogs(){
   if(logsPanel==null||!IsHandleCreated)return;
   int top=(int)Math.Round(ChromeH*LayoutScale);
   logsPanel.SetBounds(0,top,nav.Width,Math.Max(1,nav.Top-top));
  }
  void RelabelLogsPanel(){
   if(logsTitle!=null)logsTitle.Text=L.T("Логи");
   if(logsBackBtn!=null)logsBackBtn.Text=L.T("Назад");
   if(logBox!=null)logBox.AccessibleName=L.T("Логи");
   if(clearBtn!=null){
    clearBtn.AccessibleDescription=L.T("Очищает только окно логов; журнал операций и состояние моста не затрагиваются.");
    clearLogTip?.SetToolTip(clearBtn,clearBtn.AccessibleDescription);
   }
   if(reportBtn!=null&&!reportRunning){reportBtn.Text=L.T("Отчёт для поддержки");reportBtn.AccessibleName=reportBtn.Text;}
  }
  bool logsLayingOut;
  void LayoutLogInner(){
   if(logCard==null||logBox.IsDisposed)return;
   float s=LayoutScale;int R(int v)=>(int)Math.Round(v*s);
   int cw=logCard.Width,cardH=logCard.Height;
   int pad=Math.Min(R(12),Math.Max(4,Math.Min(cw,cardH)/6));
   int sbW=logScroll!=null&&logScroll.Visible?R(10):0;
   int sbGap=logScroll!=null&&logScroll.Visible?R(4):0;
   logBox.Bounds=new Rectangle(pad,pad,Math.Max(1,cw-2*pad-sbW-sbGap),Math.Max(1,cardH-2*pad));
   if(logScroll!=null)logScroll.Bounds=new Rectangle(Math.Max(1,cw-pad-sbW),pad,Math.Max(1,sbW),Math.Max(1,cardH-2*pad));
  }
  void LayoutLogs(){
   if(logCard==null||logsPanel==null||logsLayingOut)return;
   logsLayingOut=true;
   var page=logsPanel;
   page.SuspendLayout();
   try{
    float s=LayoutScale;int R(int v)=>(int)Math.Round(v*s);
    int availW=Math.Max(1,page.ClientSize.Width),availH=Math.Max(1,page.ClientSize.Height);
    int margin=Math.Min(R(Theme.ContentInset),Math.Max(2,availW/20)),gap=Math.Min(R(8),Math.Max(2,availH/36)),padBot=Math.Min(R(8),Math.Max(2,availH/40));
    int cw=Math.Max(1,Math.Min(R(W-28),availW-2*margin));
    int left=Math.Max(margin,(availW-cw)/2);
    int backW=Math.Min(cw,Math.Max(R(96),logsBackBtn.CompactWidth())),headH=R(28),headTop=R(8);
    if(logsTitle!=null)logsTitle.Bounds=new Rectangle(left,headTop,Math.Max(1,cw-backW-R(8)),headH);
    if(logsBackBtn!=null)logsBackBtn.Bounds=new Rectangle(left+cw-backW,headTop-R(1),backW,headH);
    int cardTop=headTop+headH+R(10);
    int maxBtnH=Math.Max(20,(availH-cardTop-R(32)-3*gap-padBot)/2);
    int rowBtnH=Math.Min(R(32),maxBtnH),repBtnH=Math.Min(R(34),maxBtnH);
    int repY=availH-repBtnH-padBot;
    int rowY=repY-gap-rowBtnH;
    int totalBw=Math.Max(3,cw-2*gap);
    int needDiag=Math.Max(R(72),diagBtn.CompactWidth());
    int needCopy=Math.Max(R(72),copyBtn.CompactWidth());
    int needClear=Math.Max(R(64),clearBtn.CompactWidth());
    int needSum=needDiag+needCopy+needClear;
    int wDiag,wCopy,wClear;
    if(needSum<=totalBw){
     int spare=(totalBw-needSum)/3;
     wDiag=needDiag+spare;
     wCopy=needCopy+spare;
     wClear=Math.Max(1,totalBw-wDiag-wCopy);
    }else{
     wDiag=Math.Max(1,totalBw*needDiag/needSum);
     wCopy=Math.Max(1,totalBw*needCopy/needSum);
     wClear=Math.Max(1,totalBw-wDiag-wCopy);
    }
    int row2Total=Math.Max(2,cw-gap);
    int needDoc=Math.Max(R(96),serviceDoctor.PreferredWidth()-R(20));
    int needRep=Math.Max(R(112),reportBtn.PreferredWidth()-R(20));
    int needRow2=needDoc+needRep;
    int wDoc,wRep;
    if(needRow2<=row2Total){
     int spare2=(row2Total-needRow2)/2;
     wDoc=needDoc+spare2;
     wRep=Math.Max(1,row2Total-wDoc);
    }else{
     wDoc=Math.Max(1,row2Total*needDoc/needRow2);
     wRep=Math.Max(1,row2Total-wDoc);
    }
    serviceDoctor.Bounds=new Rectangle(left,repY,wDoc,repBtnH);
    reportBtn.Bounds=new Rectangle(left+wDoc+gap,repY,wRep,repBtnH);
    diagBtn.Bounds=new Rectangle(left,rowY,wDiag,rowBtnH);
    copyBtn.Bounds=new Rectangle(left+wDiag+gap,rowY,wCopy,rowBtnH);
    clearBtn.Bounds=new Rectangle(left+wDiag+gap+wCopy+gap,rowY,wClear,rowBtnH);
    int cardH=Math.Max(20,rowY-gap-cardTop);
    logCard.Bounds=new Rectangle(left,cardTop,cw,cardH);
    LayoutLogInner();
    logScroll?.SyncFromTarget();
   }finally{
    page.ResumeLayout(true);
    page.PerformLayout();
    logsLayingOut=false;
   }
  }
  static string InferLogTag(string line)=>LogFormatting.InferTag(line);
  static string FormatLogTag(string tag)=>LogFormatting.FormatTag(tag);
  static Color LogTagColor(string tag){
   string t=(tag??"").Trim();
   return t switch{
    "OK"=>Theme.Green,
    "WARN"=>Theme.Amber,
    "ERR"=>Theme.Red,
    "DNS" or "PATCH"=>Theme.AccentHover,
    _=>Theme.Muted
   };
  }
  void AppendSemanticLogLine(string ts,string tag,string body){
   int lineStart=logBox.TextLength;
   void AppendSpan(string text,Color color){
    int start=logBox.TextLength;
    logBox.SelectionStart=start;logBox.SelectionLength=0;
    logBox.SelectionColor=color;
    logBox.AppendText(text);
   }
   AppendSpan(ts+"  ",Theme.Muted);
   if(!string.IsNullOrEmpty(tag))AppendSpan(FormatLogTag(tag),LogTagColor(tag));
   AppendSpan(body+"\r\n",Theme.LogText);
   Theme.StyleConsoleRange(logBox,lineStart,logBox.TextLength-lineStart);
   logScroll?.SyncFromTarget();
  }
  void LogRawOnly(string line){
   if(IsDisposed||string.IsNullOrWhiteSpace(line))return;
   if(!OnUiThread){
    try{if(IsHandleCreated&&!IsDisposed)BeginInvoke(new Action(()=>LogRawOnly(line)));}catch(InvalidOperationException){}
    return;
   }
   string clean=RedactLogSecrets(line);
   string ts=DateTime.Now.ToString("HH:mm:ss");
   rawLogBuffer.Append("["+ts+"] ").Append(clean).Append("\r\n");
   TrimRawLogBuffer();
  }
  static string SummarizeJsonForScreen(string clean)=>LogFormatting.SummarizeJsonForScreen(clean);
  void LogEvent(string screenLine,string rawLine,string explicitTag=null){
   if(IsDisposed||logBox.IsDisposed)return;
   if(!OnUiThread){
    try{if(IsHandleCreated&&!IsDisposed)BeginInvoke(new Action(()=>LogEvent(screenLine,rawLine,explicitTag)));}catch(InvalidOperationException){}
    return;
   }
   string cleanScreen=RedactLogSecrets(screenLine??"");
   string cleanRaw=RedactLogSecrets(string.IsNullOrWhiteSpace(rawLine)?cleanScreen:rawLine);
   var now=DateTime.UtcNow;
   string ts=DateTime.Now.ToString("HH:mm:ss");
   string tag=!string.IsNullOrWhiteSpace(explicitTag)?FormatLogTag(explicitTag):InferLogTag(cleanScreen);
   if(string.Equals(lastLogMsg,cleanScreen,StringComparison.Ordinal)&&(now-lastLogUtc).TotalSeconds<30){
    lastLogRepeat++;
    string rep=L.T("(повтор)")+" ";
    if(lastLogRepeat==1){
     rawLogBuffer.Append("["+ts+"] "+tag+rep+cleanRaw+"\r\n");
     TrimRawLogBuffer();
     AppendSemanticLogLine(ts,tag,rep+cleanScreen);
    }else{
     rawLogBuffer.Append("["+ts+"] "+tag+rep+cleanRaw+"\r\n");
     TrimRawLogBuffer();
    }
    lastLogUtc=now;
    return;
   }
   lastLogMsg=cleanScreen;lastLogUtc=now;lastLogRepeat=0;
   rawLogBuffer.Append("["+ts+"] "+tag+cleanRaw+"\r\n");
   TrimRawLogBuffer();
   AppendSemanticLogLine(ts,tag,cleanScreen);
   if(logBox.TextLength>200000){
    string keep=logBox.Text.Substring(logBox.TextLength-100000);
    logBox.Clear();logBox.SelectionColor=Theme.LogText;logBox.AppendText(keep);
    logScroll?.SyncFromTarget();
   }
  }
  void Log(string line){
   if(IsDisposed||logBox.IsDisposed)return;
   if(!OnUiThread){
    try{if(IsHandleCreated&&!IsDisposed)BeginInvoke(new Action(()=>Log(line)));}catch(InvalidOperationException){}
    return;
   }
   string clean=RedactLogSecrets(line??"");
   var now=DateTime.UtcNow;
   string ts=DateTime.Now.ToString("HH:mm:ss");
   string screenText=clean;
   string tok=CodeTable.TokenOf(clean);
   if(tok.Length>0&&CodeTable.Known(tok)&&(clean.Equals(tok,StringComparison.Ordinal)||clean.StartsWith(tok+":",StringComparison.Ordinal))){
    screenText=CodeTable.Lookup(tok).Title;
   }
   string inferred=InferLogTag(screenText);
   if(string.Equals(lastLogMsg,screenText,StringComparison.Ordinal)&&(now-lastLogUtc).TotalSeconds<30){
    lastLogRepeat++;
    string rep=L.T("(повтор)")+" ";
    rawLogBuffer.Append("["+ts+"] "+inferred+rep+clean+"\r\n");
    TrimRawLogBuffer();
    if(lastLogRepeat==1){
     AppendSemanticLogLine(ts,inferred,rep+screenText);
    }
    lastLogUtc=now;
    return;
   }
   lastLogMsg=screenText;lastLogUtc=now;lastLogRepeat=0;
   rawLogBuffer.Append("["+ts+"] "+inferred+clean+"\r\n");
   TrimRawLogBuffer();
   AppendSemanticLogLine(ts,inferred,screenText);
   if(logBox.TextLength>200000){
    string keep=logBox.Text.Substring(logBox.TextLength-100000);
    logBox.Clear();logBox.SelectionColor=Theme.LogText;logBox.AppendText(keep);
    logScroll?.SyncFromTarget();
   }
  }
  void TrimRawLogBuffer(){
   if(rawLogBuffer.Length>200000)rawLogBuffer.Remove(0,rawLogBuffer.Length-100000);
  }
  void LogBlock(string text){
   if(IsDisposed||logBox.IsDisposed||text==null)return;
   if(!OnUiThread){
    try{if(IsHandleCreated&&!IsDisposed)BeginInvoke(new Action(()=>LogBlock(text)));}catch(InvalidOperationException){}
    return;
   }
   lastLogMsg=null;string clean=RedactLogSecrets(text).Replace("\r\n","\n").Replace("\n","\r\n")+"\r\n";rawLogBuffer.Append(clean);TrimRawLogBuffer();
   string jsonSummary=SummarizeJsonForScreen(clean);
   if(jsonSummary!=null){
    string ts=DateTime.Now.ToString("HH:mm:ss");
    AppendSemanticLogLine(ts,InferLogTag(jsonSummary),jsonSummary);
   }else{
    int blockStart=logBox.TextLength;
    logBox.SelectionStart=blockStart;logBox.SelectionLength=0;logBox.SelectionColor=Theme.LogText;logBox.AppendText(clean);
    Theme.StyleConsoleRange(logBox,blockStart,logBox.TextLength-blockStart);
    logScroll?.SyncFromTarget();
   }
   if(logBox.TextLength>200000){string keep=logBox.Text.Substring(logBox.TextLength-100000);logBox.Clear();logBox.SelectionColor=Theme.LogText;logBox.AppendText(keep);Theme.StyleConsole(logBox);logScroll?.SyncFromTarget();}
  }
  void UpdateSupportReportUi(){
   if(IsDisposed)return;
   if(reportBtn!=null){reportBtn.Text=reportRunning?L.T("Готовлю отчёт…"):L.T("Отчёт для поддержки");reportBtn.AccessibleName=reportBtn.Text;}
   UpdateButtons();
  }
  async Task SupportReportAsync(){
   if(busy||reportRunning||doctorRunning||IsDisposed)return;
   reportRunning=true;
   try{
    UpdateSupportReportUi();
    int opAtStart=opSerial;
    bool core0=Program.Core,ide0=Program.Ide,cli0=Program.Cli,gem0=Program.Gemini,goo0=Program.Google;
    var captured=CaptureDiagnosticContext();var selected=Current;var input=CollectReportInput();bool english=L.En;
    using var cts=CancellationTokenSource.CreateLinkedTokenSource(lifeCts.Token);
    reportCts=cts;cts.CancelAfter(ReportWaitBudget());
    var diagnosis=await diagnosticUi.DiagnoseAsync(selected.Servers,selected.Template,selected.Custom?null:selected.Name,cts.Token).WaitAsync(cts.Token);
    var doctor=await diagnosticUi.RunDoctorAsync(cts.Token).WaitAsync(cts.Token);
    var ctx=await diagnosticUi.RedactionAsync(cts.Token).WaitAsync(cts.Token);
    cts.Token.ThrowIfCancellationRequested();
    bool scopeChanged=core0!=Program.Core||ide0!=Program.Ide||cli0!=Program.Cli||gem0!=Program.Gemini||goo0!=Program.Google;
    if(IsDisposed||opAtStart!=opSerial||scopeChanged||captured.Context==null||captured.Revision!=Volatile.Read(ref evidenceSerial)||captured.Context!=HealthContext()||selected.SelectionId!=Current.SelectionId||english!=L.En){
     if(!IsDisposed)Log(L.En?"Support report discarded: context changed; retry.":"Отчёт отменён: условия изменились; повторите подготовку.");
     return;
    }
    input.DiagnosisJson=diagnosis.Code==0?diagnosis.Output:null;input.DiagnosisCode=diagnosis.Code==0?null:CodeOfOutput(diagnosis.Output??"");input.DoctorText=doctor.ToText();
    if(windowSession.Interactive||HasPatchScanTestOverride()){try{var patchOpts=BuildPatchScanOptions();input.PatchStatuses=await Task.Run(()=>PatchScanner.Scan(patchOpts).ToArray(),cts.Token);}catch(OperationCanceledException){throw;}catch{}}
    cts.Token.ThrowIfCancellationRequested();
    bool postPatchScopeChanged=core0!=Program.Core||ide0!=Program.Ide||cli0!=Program.Cli||gem0!=Program.Gemini||goo0!=Program.Google;
    if(IsDisposed||opAtStart!=opSerial||postPatchScopeChanged||captured.Context==null||captured.Revision!=Volatile.Read(ref evidenceSerial)||captured.Context!=HealthContext()||selected.SelectionId!=Current.SelectionId||english!=L.En){
     if(!IsDisposed)Log(L.En?"Support report discarded: context changed; retry.":"Отчёт отменён: условия изменились; повторите подготовку.");
     return;
    }
    string text=SupportReport.Prepare(input,ctx);
    reportMaskRegenerator=mask=>{input.MaskSensitive=mask;return SupportReport.Prepare(input,ctx);};
    if(!IsDisposed)diagnosticUi.PreviewReport(text);
   }catch(OperationCanceledException){if(!IsDisposed)Log(L.En?"Support report cancelled or timed out.":"Подготовка отчёта отменена или превысила время ожидания.");}
   catch(Exception e){if(!IsDisposed){LogEvent(L.T("Не удалось подготовить отчёт для поддержки"),"Support report error: "+e.GetType().Name+": "+e.Message,"ERR");if(windowSession.Interactive)CompactDialog.Alert(this,Text,L.En?"Could not prepare the report. See Logs and retry.":"Не удалось подготовить отчёт. См. Логи и повторите.",danger:true);}}
   finally{
    reportMaskRegenerator=null;reportCts=null;reportRunning=false;
    // Refresh reads a fresh snapshot (UpdateButtons); its failure must not fault the report task or mask the handled error.
    if(!IsDisposed){try{UpdateSupportReportUi();}catch{}}
   }
  }
  internal ReportInput CollectReportInput(){
   string journal=ReadRecoveryJournal();string phase=Recovery.PhaseOfJournal(journal);
   var rules=new List<string>();
   if(!string.IsNullOrWhiteSpace(last)){
    try{
     using var sdoc=JsonDocument.Parse(last);var sr=sdoc.RootElement;
     if(sr.TryGetProperty("Status",out var st)&&st.ValueKind==JsonValueKind.Object)sr=st;
     if(sr.TryGetProperty("AppliedTargets",out var at)&&at.ValueKind==JsonValueKind.Array)
      foreach(var x in at.EnumerateArray())if(x.ValueKind==JsonValueKind.String&&!string.IsNullOrWhiteSpace(x.GetString()))rules.Add(x.GetString());
    }catch{}
   }
   if(rules.Count==0&&!string.IsNullOrWhiteSpace(journal)){
    try{using var doc=JsonDocument.Parse(journal);if(doc.RootElement.TryGetProperty("Targets",out var tg)&&tg.ValueKind==JsonValueKind.Array)foreach(var x in tg.EnumerateArray())if(x.ValueKind==JsonValueKind.String)rules.Add(x.GetString());}catch{}
   }
   var sourceLines=rawLogBuffer.Length>0
    ?rawLogBuffer.ToString().Split(new[]{"\r\n","\n"},StringSplitOptions.RemoveEmptyEntries)
    :(logBox.IsDisposed?Array.Empty<string>():logBox.Lines);
   string[] recentLogs=sourceLines
    .Where(l=>!l.TrimStart().StartsWith("{",StringComparison.Ordinal)&&!l.TrimStart().StartsWith("[{",StringComparison.Ordinal)&&
              (l.Contains("ERR ",StringComparison.Ordinal)||l.Contains("WARN ",StringComparison.Ordinal)||l.Contains("FAIL",StringComparison.Ordinal)))
    .TakeLast(20).ToArray();
   string services=string.Format("Core={0}, Ide={1}, Cli={2}, Gemini={3}, Browser={4}",Program.Core,Program.Ide,Program.Cli,Program.Gemini,Program.Google);
   return new ReportInput{GeneratedUtc=DateTime.UtcNow,ExeVersion=AppInfo.Version,CatalogVersion=ProfileCatalog.BuiltIn.Version,CatalogUpdated=ProfileCatalog.BuiltIn.Updated,
    Os=Environment.OSVersion.VersionString+(Environment.Is64BitOperatingSystem?" x64":" x86"),JournalPhase=phase??L.T("нет"),JournalJson=journal,Profile=Current.Custom?L.T("свой профиль"):Current.Name,
    SelectedServices=services,EffectiveRules=rules.ToArray(),RecentLogs=recentLogs,
    HealthKind=(health??lastCheck)==null?L.T("не выполнялась"):(health??lastCheck).Kind.ToString(),HealthCode=(health??lastCheck)?.Code,HealthUtc=(health??lastCheck)?.Utc.ToString("yyyy-MM-dd HH:mm"),Operations=history.Load(),
    CustomProfile=Current.Custom,DiagnosisJson=lastDiagnosis.Code==0?lastDiagnosis.Output:null,DiagnosisCode=lastDiagnosis.Code==0?null:CodeOfOutput(lastDiagnosis.Output??"")};
  }
  void ShowReportPreview(string text){
   using(var dlg=new ReportPreviewForm(text,reportMaskRegenerator)){
    if(dlg.ShowDialog(this)==DialogResult.OK){
     string finalReport=dlg.ReportText;
     using(var sfd=new SaveFileDialog{Title=L.T("Сохранить отчёт для поддержки"),Filter=L.T("Текстовый файл (*.txt)|*.txt"),FileName="AGDNS-report-"+DateTime.Now.ToString("yyyyMMdd-HHmm")+".txt",OverwritePrompt=true}){
      if(sfd.ShowDialog(this)==DialogResult.OK){
       try{File.WriteAllText(sfd.FileName,finalReport,new System.Text.UTF8Encoding(true));Log(CodeTable.Lookup("REPORT_SAVED").Title+": "+sfd.FileName);history.Append("report","REPORT_SAVED",true,"");CompactDialog.Alert(this,Text,CodeTable.Lookup("REPORT_SAVED").Text+"\n"+CodeTable.Lookup("REPORT_SAVED").Action);}
       catch(Exception e){Log("Отчёт не сохранён: "+e.Message);CompactDialog.Alert(this,Text,CodeTable.Lookup("REPORT_SAVE_FAILED").Text+"\n"+CodeTable.Lookup("REPORT_SAVE_FAILED").Action,danger:true);}
      }
     }
    }
   }
  }
 }

 internal static class LogFormatting {
  internal static string FormatTag(string raw){
   string t=(raw??"").Trim().ToUpperInvariant();
   return t switch{
    "ERR"=>"ERR   ",
    "WARN"=>"WARN  ",
    "OK"=>"OK    ",
    "PATCH"=>"PATCH ",
    "DNS"=>"DNS   ",
    "INFO"=>"INFO  ",
    ""=>"",
    _=>t.Length>=5?t.Substring(0,5)+" ":t.PadRight(6)
   };
  }

  internal static string InferTag(string line){
   if(string.IsNullOrWhiteSpace(line))return "INFO  ";
   if(line.StartsWith("ERR ",StringComparison.Ordinal)||line.StartsWith("WARN ",StringComparison.Ordinal)||line.StartsWith("DNS ",StringComparison.Ordinal)||line.StartsWith("OK ",StringComparison.Ordinal)||line.StartsWith("INFO ",StringComparison.Ordinal)||line.StartsWith("PATCH ",StringComparison.Ordinal))return "";
   string lo=line.ToLowerInvariant();
   if(lo.Contains("ошиб")||lo.Contains("не удал")||lo.Contains("failed")||lo.Contains("error")||lo.Contains("прервана")||lo.Contains("не сохранён")||lo.Contains("файл занят")||lo.Contains("file in use"))return "ERR   ";
   if(lo.Contains("конфликт")||lo.Contains("conflict")||lo.Contains("предупрежд")||lo.Contains("внимание")||lo.Contains("отозвано")||lo.Contains("revoked")||lo.Contains("устарел")||lo.Contains("stale")||lo.Contains("не проверен")||lo.Contains("not verified")||lo.Contains("не подтверд")||lo.Contains("unconfirmed")||lo.Contains("отмен")||lo.Contains("cancel")||lo.Contains("fallback")||lo.Contains("требует")||lo.Contains("requires")||lo.Contains("не поддержива")||lo.Contains("unsupported")||lo.Contains("warn"))return "WARN  ";
   if(lo.Contains("patch")||lo.Contains("патч"))return "PATCH ";
   if(lo.Contains("подключение:")||lo.Contains("connecting:")||lo.Contains("отключение")||lo.Contains("disconnecting")||lo.Contains("починка моста")||lo.Contains("repairing bridge"))return "DNS   ";
   if(lo.Contains("подключён")||lo.Contains("connected")||lo.Contains("активен")||lo.Contains("active")||lo.Contains("выполнено")||lo.Contains("completed")||lo.Contains("сохран")||lo.Contains("saved")||lo.Contains("подтвержд")||lo.Contains("verified")||lo.Contains("пройдена")||lo.Contains("passed")||lo.Contains("выбран лучший")||lo.Contains("best profile")||lo.Contains("активирован")||lo.Contains("activated"))return "OK    ";
   if(lo.Contains("dns")||lo.Contains("doh")||lo.Contains("nrpt")||lo.Contains("мост")||lo.Contains("bridge")||lo.Contains("замер")||lo.Contains("benchmark")||lo.Contains("статус:")||lo.Contains("status:")||lo.Contains("пинг")||lo.Contains("ping")||lo.Contains("профиль")||lo.Contains("profile"))return "DNS   ";
   return "INFO  ";
  }

  internal static string SummarizeJsonForScreen(string clean){
   string t=(clean??"").Trim();
   if(t.Length==0||(t[0]!='{'&&t[0]!='['))return null;
   try{
    using var doc=JsonDocument.Parse(t);
    var root=doc.RootElement;
    if(root.ValueKind!=JsonValueKind.Object)return L.T("Технические данные записаны (см. «Копировать»).");
    var parts=new List<string>();
    string GetStr(JsonElement el,string name)=>el.ValueKind==JsonValueKind.Object&&el.TryGetProperty(name,out var p)&&p.ValueKind==JsonValueKind.String?p.GetString():null;
    bool? GetBool(JsonElement el,string name)=>el.ValueKind==JsonValueKind.Object&&el.TryGetProperty(name,out var p)&&(p.ValueKind==JsonValueKind.True||p.ValueKind==JsonValueKind.False)?p.GetBoolean():(bool?)null;
    var st=root.TryGetProperty("Status",out var sObj)&&sObj.ValueKind==JsonValueKind.Object?sObj:root;
    string code=GetStr(root,"Code")??GetStr(st,"Code");
    string msg=GetStr(root,"Message")??GetStr(root,"Summary")??GetStr(st,"Summary");
    string profile=GetStr(st,"ProfileName")??GetStr(root,"ProfileName")??GetStr(st,"Resolver")??GetStr(root,"Resolver");
    if(!string.IsNullOrWhiteSpace(profile)&&profile.Contains("://",StringComparison.Ordinal)){
     if(Uri.TryCreate(profile,UriKind.Absolute,out var u)&&!string.IsNullOrWhiteSpace(u.Host))profile=u.Host;
    }
    bool? active=GetBool(st,"Active");
    bool? alt=GetBool(st,"AltHostsActive");
    bool? nrptEff=GetBool(root,"NrptEffective");
    string nrptEffStr=GetStr(root,"NrptEffective");
    if(!nrptEff.HasValue&&!string.IsNullOrWhiteSpace(nrptEffStr)){
     if(nrptEffStr.StartsWith("Effective",StringComparison.OrdinalIgnoreCase)||nrptEffStr.StartsWith("Active",StringComparison.OrdinalIgnoreCase)||nrptEffStr.Contains("match",StringComparison.OrdinalIgnoreCase))nrptEff=true;
     else if(nrptEffStr.Contains("NOT",StringComparison.OrdinalIgnoreCase)||nrptEffStr.Contains("MISMATCH",StringComparison.OrdinalIgnoreCase)||nrptEffStr.Contains("FAIL",StringComparison.OrdinalIgnoreCase))nrptEff=false;
    }
    if(!string.IsNullOrWhiteSpace(code)){
     var ci=CodeTable.Known(code)?CodeTable.Lookup(code):null;
     parts.Add(ci!=null?ci.Title:code);
    }
    string reasonText=GetStr(root,"ReasonText");
    string reasonCode=GetStr(root,"Reason");
    if(!string.IsNullOrWhiteSpace(reasonText)&&reasonText.Length<=140)parts.Add(L.T("Причина: ")+reasonText);
    else if(!string.IsNullOrWhiteSpace(reasonCode)&&!string.Equals(reasonCode,code,StringComparison.OrdinalIgnoreCase))parts.Add(L.T("Причина: ")+reasonCode);
    if(active==true)parts.Add(L.T("мост активен"));
    else if(alt==true)parts.Add(L.T("запасной режим hosts"));
    if(!string.IsNullOrWhiteSpace(profile))parts.Add(profile);
    if(nrptEff==true)parts.Add(L.T("NRPT работает"));
    else if(nrptEff==false&&active==true)parts.Add(L.T("NRPT не отвечает"));
    if(root.TryGetProperty("SystemResolver",out var sr)&&sr.ValueKind==JsonValueKind.Array){
     int total=0,resolved=0;
     foreach(var h in sr.EnumerateArray()){
      total++;
      bool ok=(h.TryGetProperty("MatchesProvider",out var mp)&&mp.ValueKind==JsonValueKind.True)||
              (h.TryGetProperty("A",out var aArr)&&aArr.ValueKind==JsonValueKind.Array&&aArr.GetArrayLength()>0);
      if(ok)resolved++;
     }
     if(total>0)parts.Add(L.F("домены {0}/{1}",resolved,total));
    }
    if(!string.IsNullOrWhiteSpace(msg)&&msg.Length<=120)parts.Add(msg);
    if(parts.Count==0)return L.T("Технические данные записаны.");
    return string.Join(" · ",parts.Distinct(StringComparer.OrdinalIgnoreCase));
   }catch{
    return L.T("Технические данные записаны.");
   }
  }
 }
}
