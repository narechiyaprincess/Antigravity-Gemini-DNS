using System;
using System.ComponentModel;
using System.Linq;
using System.Threading;
using System.Threading.Tasks;

namespace AntigravityGeminiDns {
 public sealed partial class MainForm {
  internal FakeDiagnosticUiServices DiagnosticTestServices=>diagnosticUi as FakeDiagnosticUiServices??throw new InvalidOperationException("Diagnostic test services require a smoke form");
  [DesignerSerializationVisibility(DesignerSerializationVisibility.Hidden)]
  internal Func<string> CatalogRevisionSource{get=>DiagnosticTestServices.Catalog;set=>DiagnosticTestServices.Catalog=value;}
  [DesignerSerializationVisibility(DesignerSerializationVisibility.Hidden)]
  internal Func<CancellationToken,Task<DoctorReport>> DoctorSource{get=>DiagnosticTestServices.Doctor;set=>DiagnosticTestServices.Doctor=value;}
  [DesignerSerializationVisibility(DesignerSerializationVisibility.Hidden)]
  internal Func<CancellationToken,Task<(int Code,string Output)>> ReportDiagnosisSource{get=>DiagnosticTestServices.Diagnosis;set=>DiagnosticTestServices.Diagnosis=value;}
  [DesignerSerializationVisibility(DesignerSerializationVisibility.Hidden)]
  internal Func<CancellationToken,Task<RedactionContext>> ReportRedactionSource{get=>DiagnosticTestServices.Redaction;set=>DiagnosticTestServices.Redaction=value;}
  [DesignerSerializationVisibility(DesignerSerializationVisibility.Hidden)]
  internal Action<string> ReportPreviewSource{get=>DiagnosticTestServices.Preview;set=>DiagnosticTestServices.Preview=value;}
  internal TimeSpan ReportDeadline=TimeSpan.FromSeconds(60);
  partial void ConfigureDiagnosticTestDeadline(ref TimeSpan deadline){deadline=ReportDeadline;}
  internal Task DoctorForTest()=>DoctorAsync();
  internal bool DoctorRunningForTest=>doctorRunning;
  internal Task SupportReportForTest()=>SupportReportAsync();
  internal bool ReportRunningForTest=>reportRunning;
  internal DoctorView DiagnosticViewForTest=>diagnosticView;
  internal bool DiagnosticVisibleForTest=>diagnosticPanel!=null&&diagnosticPanel.Visible;
  internal void CloseDiagnosticForTest(bool restoreTab=true)=>CloseDiagnosticPanel(restoreTab);
  internal static Func<string,bool> ClipboardCopyOverride;
  static partial void OverrideTryCopyTextForTests(string text,ref bool? result){if(ClipboardCopyOverride!=null)result=ClipboardCopyOverride(text);}
  internal int BenchRowsRunningCountForTest=>benchRows.Count(r=>r.Running);
  internal void SimulateLateBenchProgressForTest(string id)=>OnBenchProgress(new BenchProgress{ProfileId=id,ProfileFinished=false,Partial=new ProfileResult{Id=id,Verdict="Good"}},benchRunSerial-1);
  internal void ClickTrayExitForTest()=>trayExit?.PerformClick();
 }
 internal sealed partial class DoctorView {
  internal PillButton CopyButtonForTest=>copy;
  internal System.Windows.Forms.Panel RowsPanelForTest=>rows;
 }
}
