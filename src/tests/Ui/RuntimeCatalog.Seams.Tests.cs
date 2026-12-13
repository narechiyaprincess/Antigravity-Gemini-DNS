using System;
using System.Collections.Generic;
using System.Collections.Immutable;
using System.IO;
using System.Linq;

namespace AGDNS {
 public static partial class RuntimeCatalog {
  internal static void ResetForTests(){lock(gate){directory=null;rootsPath=null;current=null;}}
 }
}
