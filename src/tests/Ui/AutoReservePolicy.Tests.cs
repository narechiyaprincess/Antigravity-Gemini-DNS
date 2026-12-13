using System;
using System.Collections.Generic;

namespace AGDNS {
 // O7-05 lab policy (TESTS assembly only): bounded automatic reserve switching over a pre-confirmed
 // pair+scope. A fake applier binds through the coordinator seam in tests; no live writer exists here.
 internal enum ReserveEvidence { SuspectTimeout, ConfirmedProviderFailure, ForeignDrift, Healthy }
 internal sealed class AutoReservePolicy {
  public const int MaxDecisions = 3;
  public static readonly TimeSpan Cooldown = TimeSpan.FromMinutes(10);
  string approvedFrom = "", approvedTo = "";
  long approvedContextRev;
  bool hasApproval;
  public bool Stopped { get; private set; }
  public int Decisions { get; private set; }
  DateTime? lastDecisionUtc;
  public readonly List<string> History = new List<string>();

  public void Approve(string fromId, string toId, long contextRevision) {
   approvedFrom = fromId ?? ""; approvedTo = toId ?? ""; approvedContextRev = contextRevision; hasApproval = true;
  }
  public void Stop() { Stopped = true; History.Add("STOP"); }

  // null = decision allowed now; otherwise the exact refusal/decision code recorded in History.
  public string Decide(string fromId, string candidateId, long contextRevision, ReserveEvidence evidence, bool resolverKnown, DateTime nowUtc) {
   string code;
   if (Stopped) code = "AUTORESERVE_STOPPED";
   else if (!hasApproval) code = "AUTORESERVE_NOT_APPROVED";
   else if (!string.Equals(fromId, approvedFrom, StringComparison.OrdinalIgnoreCase) || !string.Equals(candidateId, approvedTo, StringComparison.OrdinalIgnoreCase)) code = "AUTORESERVE_OUT_OF_SCOPE";
   else if (contextRevision != approvedContextRev) code = "AUTORESERVE_CONTEXT_CHANGED";
   else if (evidence != ReserveEvidence.ConfirmedProviderFailure) code = "AUTORESERVE_EVIDENCE";
   else if (!resolverKnown) code = "AUTORESERVE_RESOLVER_UNKNOWN";
   else if (Decisions >= MaxDecisions) code = "AUTORESERVE_CAP";
   else if (lastDecisionUtc != null && nowUtc - lastDecisionUtc.Value < Cooldown) code = "AUTORESERVE_COOLDOWN";
   else code = null;
   if (code != null) { History.Add(code); return code; }
   Decisions++;
   lastDecisionUtc = nowUtc;
   History.Add("AUTORESERVE_DECISION");
   return null;
  }
 }
}
