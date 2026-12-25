using System;
using System.Collections.Immutable;
using System.Threading;
using System.Runtime.InteropServices;
using System.Drawing;

namespace AGDNS {
 public static partial class UiSurfaceCheck {
  internal static PatchTargetStatus[] PatchCaptureStates(){
   var noRules=ImmutableArray<PatchRuleSummary>.Empty;
   var rules=ImmutableArray.Create(
    new PatchRuleSummary("fixture-full",L.En?"2.40+ x64 · Full region bypass (recommended)":"2.40+ x64 · Полный обход региона (рекомендуется)","",true,""),
    new PatchRuleSummary("fixture-alt",L.En?"Alternative":"Альтернативное правило","",true,""));
   return new[]{
    new PatchTargetStatus(PatchTargetId.Antigravity,"Antigravity",PatchState.Patched,"",@"C:\Users\demo\AppData\Local\Programs\Antigravity\resources\bin\language_server.exe","2.42.0","Fixture",new string('A',64),251658240,true,false,true,null,null,null,null,rules,Architecture:"x64",SignatureState:PatchSignatureState.InvalidatedByPatch,SignaturePublisher:"Google LLC"),
    new PatchTargetStatus(PatchTargetId.AntigravityIde,"Antigravity IDE",PatchState.IncompatibleVersion,"",@"C:\Users\demo\AppData\Local\Programs\Antigravity IDE\resources\app\out\main.js","2.10.0","Fixture",new string('B',64),12897485,false,false,false,null,PatcherCodes.NoVerifiedRuleForBuild,null,null,noRules,Architecture:"JS"),
    new PatchTargetStatus(PatchTargetId.CliAgy,"CLI (agy)",PatchState.NotInstalled,"",null,null,null,null,0,false,false,false,null,PatcherCodes.NotInstalled,null,null,noRules)
   };
  }
  internal static PatchTargetStatus[] PatchCaptureMatchedStates(){
   var states=PatchCaptureStates();
   var desktop=states[0];
   var ide=states[1];
   var js=new PatchRuleSummary("fixture-js",L.En?"JS · Region bypass (recommended)":"JS · Обход региона (рекомендуется)","",true,"");
   states[1]=desktop with{TargetId=ide.TargetId,DisplayName=ide.DisplayName,TargetPath=ide.TargetPath,Version=ide.Version,
    Architecture=ide.Architecture,FileSize=ide.FileSize,AvailableRules=ImmutableArray.Create(js,desktop.AvailableRules[1])};
   states[2]=desktop with{TargetId=states[2].TargetId,DisplayName=states[2].DisplayName,Version="1.5.30",FileSize=92345678,
    TargetPath=@"C:\Users\demo\AppData\Local\agy\bin\agy.exe",AvailableRules=ImmutableArray.Create(new PatchRuleSummary("fixture-cli","CLI · x64","",true,""))};
   return states;
  }
  internal static PatchTargetStatus[] PatchCaptureReadyStates(){
   var noRules=ImmutableArray<PatchRuleSummary>.Empty;
   var rule=new PatchRuleSummary("antigravity-ls-region-x64","Отключение проверки региона (language_server.exe)","Disable region check (language_server.exe)",true,"Совместимо с v2.36.0");
   return new[]{
    new PatchTargetStatus(PatchTargetId.Antigravity,"Antigravity",PatchState.Unpatched,"",@"C:\Apps\Antigravity\resources\bin\language_server.exe","2.36.0","AsarHeader",new string('A',64),1048576,true,true,false,null,"READY_TO_PATCH",null,null,ImmutableArray.Create(rule),Architecture:"x64",SignatureState:PatchSignatureState.Valid,SignatureMatched:true),
    new PatchTargetStatus(PatchTargetId.AntigravityIde,"Antigravity IDE",PatchState.IncompatibleVersion,"",@"C:\Apps\Antigravity IDE\resources\app\main.js","2.36.0","PackageJson",new string('B',64),262144,false,false,false,null,PatcherCodes.NoVerifiedRuleForBuild,null,null,noRules),
    new PatchTargetStatus(PatchTargetId.CliAgy,"CLI (agy)",PatchState.NotInstalled,"",null,null,null,null,0,false,false,false,null,PatcherCodes.NotInstalled,null,null,noRules)
   };
  }

  [DllImport("gdi32.dll")] static extern IntPtr SelectObject(IntPtr dc,IntPtr obj);
  [DllImport("gdi32.dll")] static extern uint GetFontData(IntPtr dc,uint table,uint offset,[Out] byte[] bytes,uint size);
  // A managed FontFamily name alone does not detect a silent font substitution by GDI.
  internal static void VerifyEmbeddedFace(Graphics graphics,Font font,string face){
   using var stream=typeof(EmbeddedFonts).Assembly.GetManifestResourceStream("Font.AGDNSSans-"+face+".ttf");
   var expected=new byte[stream.Length];
   stream.ReadExactly(expected);
   var actual=new byte[expected.Length];
   var hfont=font.ToHfont();
   try{
    var dc=graphics.GetHdc();
    try{
     var previous=SelectObject(dc,hfont);
     if(previous==IntPtr.Zero)throw new InvalidOperationException("GDI_FONT_SELECTION "+face);
     try{
      if(GetFontData(dc,0,0,null,0)!=expected.Length||GetFontData(dc,0,0,actual,(uint)actual.Length)!=expected.Length||
         !actual.AsSpan().SequenceEqual(expected))throw new InvalidOperationException("GDI_FONT_SUBSTITUTION "+face+" "+font.Name);
     }finally{SelectObject(dc,previous);}
    }finally{graphics.ReleaseHdc(dc);}
   }finally{DeleteObject(hfont);}
   Console.WriteLine("GDI_FONT_PASS "+face+" bytes="+expected.Length+" size="+font.Size+" "+font.Unit);
  }

  internal static void CheckVisualContracts(MainForm form){
   form.VerifyPageFonts();
   var nav=(NavBar)form.NavControl;
   for(int x=0;x<nav.Width;x++){
    int index=NavBar.CellAt(x,nav.Width);
    if(index<0||!NavBar.Pill(index,nav.Width,nav.Height,1f,NavBar.Count).Contains(x,0))throw new InvalidOperationException("NAV_TAB_MISMATCH x="+x);
   }
   var tabs=nav.AccessibilityObject;
   if(tabs.GetChildCount()!=NavBar.Count)throw new InvalidOperationException("NAV_ACCESSIBILITY_COUNT");
   tabs.GetChild(NavBar.InfoIndex).DoDefaultAction();
   if(nav.Selected!=NavBar.InfoIndex||tabs.GetSelected()?.Name!=L.T(NavBar.Labels[NavBar.InfoIndex]))throw new InvalidOperationException("NAV_ACCESSIBILITY_ACTION");
   form.SelectTab(0);

   using var show=new EventWaitHandle(true,EventResetMode.AutoReset);
   using var early=new MainForm(true);
   early.RegisterShowEvent(show);
   for(int attempt=0;attempt<30&&!early.Visible;attempt++)Pump(20);
   if(!early.Visible||early.Opacity!=1d)throw new InvalidOperationException("UI_EARLY_REOPEN");
   bool motionWasEnabled=Motion.Enabled;
   try{
    Motion.Enabled=true;
    for(int attempt=0;attempt<3;attempt++){
     early.Hide();early.ShowWindow();
     if(!early.Visible||early.Opacity!=1d)throw new InvalidOperationException("UI_REOPEN_FRAME");
    }
   }finally{Motion.Enabled=motionWasEnabled;}
   Console.WriteLine("UI_PRESENTATION_CONTRACTS_PASS");
  }
 }
}
