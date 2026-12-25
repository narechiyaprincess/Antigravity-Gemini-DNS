using System;
using System.Drawing;
using System.Linq;
using System.Threading;
using System.Windows.Forms;

namespace AGDNS {
 internal sealed partial class LogoBox {
  internal PowerLineStatus? PulsePowerForTest;
  partial void OverridePulsePowerForTests(ref PowerLineStatus power){if(PulsePowerForTest.HasValue)power=PulsePowerForTest.Value;}
 }
 public static partial class OfflineTests {
  static void RunVisualBrandTests(){
   using(var table=new BenchTable()){
    var missing=new BenchRow{Id="missing",Name="Missing",Result=new ProfileResult{Final=true,MedianMs=-1}};
    var slow=new BenchRow{Id="slow",Name="Beta",Result=new ProfileResult{Final=true,SampleCount=5,WorstMs=100,MedianMs=100,Availability=.5}};
    var fast=new BenchRow{Id="fast",Name="Alpha",Result=new ProfileResult{Final=true,SampleCount=5,WorstMs=20,MedianMs=20,Availability=1}};
    table.Rows.AddRange(new[]{missing,slow,fast});
    table.SortColumn(2);
    Check(table.DisplayRows.Select(r=>r.Id).SequenceEqual(new[]{"fast","slow","missing"}),"brand benchmark: latency sorts ascending, unavailable samples last");
    table.SortColumn(2);
    Check(table.DisplayRows.Select(r=>r.Id).SequenceEqual(new[]{"slow","fast","missing"}),"brand benchmark: repeated header reverses values, unavailable samples remain last");
    table.SortColumn(1);
    Check(table.DisplayRows.First()==fast,"brand benchmark: availability starts with highest success rate");
    table.SortColumn(0);
    Check(table.DisplayRows.First()==fast&&table.Rows[0]==missing,"brand benchmark: name sorting preserves the engine result order");
    }
    // O7-03: one-shot ring pulse on badge change; stops at the final frame when hidden; off when animations are off.
    {
     bool prevEnabled=Motion.Enabled,prevUser=Motion.UserEnabled,prevInteractive=Motion.Interactive;
     try {
      Motion.Configure(true,true);
      using var host=new Form{ClientSize=new Size(220,220),ShowInTaskbar=false};
      using var logo=new LogoBox{Size=new Size(180,180),Location=new Point(20,20)};
      host.Controls.Add(logo);host.Show();Application.DoEvents();
      bool canPulse=Motion.Enabled;
      logo.PulsePowerForTest=PowerLineStatus.Offline;
      logo.Badge=LogoBadge.Applied;
      for(int i=0;i<20;i++){Application.DoEvents();Thread.Sleep(5);}
      Check(logo.RingPulseValueForTest==0f,"O7-03: on battery the badge never starts a ring pulse");
      logo.PulsePowerForTest=PowerLineStatus.Online;
      logo.Badge=LogoBadge.Verified;
      if(canPulse){
       for(int i=0;i<100&&logo.RingPulseValueForTest<=0f;i++){Application.DoEvents();Thread.Sleep(5);}
       Check(logo.RingPulseValueForTest>0f,"O7-03: badge change starts the one-shot ring pulse");
       logo.Hide();
       for(int i=0;i<60;i++){Application.DoEvents();Thread.Sleep(5);}
       Check(logo.RingPulseValueForTest==1f,"O7-03: hiding the owner stops the pulse at its final frame (no tray paints)");
       logo.Show();Application.DoEvents();
       Motion.Configure(true,false);
       logo.Badge=LogoBadge.Warning;Application.DoEvents();
       Check(logo.RingPulseValueForTest==1f,"O7-03: pulse does not start while animations are off (opt-out/reduced)");
      }
     } finally { Motion.Configure(prevInteractive,prevUser); }
    }
    {
     // closing marker kept from the original using block above
   }
  }
 }
}
