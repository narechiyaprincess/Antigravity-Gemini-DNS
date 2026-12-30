using System;
using System.Collections.Generic;
using System.Drawing;
using System.Net;
using System.Runtime.InteropServices;
using System.Text;
using System.Text.RegularExpressions;
using System.Windows.Forms;

namespace AGDNS {
  internal enum ReleaseNoteBlockKind { Heading, SubHeading, Quote, Bullet, Paragraph }

  internal sealed record ReleaseNoteBlock(ReleaseNoteBlockKind Kind, string Text, int IndentLevel = 0);

  // Safe, offline-only Markdown & HTML sanitizer and structured renderer for GitHub Release Notes and local Changelog.
  // Never executes HTML/JS, never fetches external images, strips raw HTML tags, and falls back cleanly on empty input.
  internal static class ReleaseNotesFormatter {
    const int EM_SETPARAFORMAT = 0x0447;
    const uint PFM_STARTINDENT = 0x00000001;
    const uint PFM_RIGHTINDENT = 0x00000002;
    const uint PFM_OFFSET = 0x00000004;
    const uint PFM_TABSTOPS = 0x00000010;
    const uint PFM_SPACEBEFORE = 0x00000040;
    const uint PFM_SPACEAFTER = 0x00000080;
    const uint PFM_LINESPACING = 0x00000100;

    [StructLayout(LayoutKind.Sequential)]
    struct ParaFormat2 {
      public int cbSize;
      public uint dwMask;
      public short wNumbering, wEffects;
      public int dxStartIndent, dxRightIndent, dxOffset;
      public short wAlignment, cTabCount;
      [MarshalAs(UnmanagedType.ByValArray, SizeConst = 32)]
      public int[] rgxTabs;
      public int dySpaceBefore, dySpaceAfter, dyLineSpacing;
      public short sStyle;
      public byte bLineSpacingRule, bOutlineLevel;
      public short wShadingWeight, wShadingStyle, wNumberingStart, wNumberingStyle, wNumberingTab, wBorderSpace, wBorderWidth, wBorders;
    }

    [DllImport("user32.dll", CharSet = CharSet.Auto)]
    static extern IntPtr SendMessage(IntPtr hWnd, int msg, IntPtr wParam, ref ParaFormat2 lParam);

    static void ApplyParagraphFormat(RichTextBox box, int start, int length, int startIndentTwips, int offsetTwips, int spaceBeforeTwips, int spaceAfterTwips, int lineSpacingRule5, int tabStopTwips = 0) {
      if (box == null || box.IsDisposed || !box.IsHandleCreated) return;
      try {
        box.SelectionStart = start;
        box.SelectionLength = Math.Max(0, length);
        uint mask = PFM_STARTINDENT | PFM_RIGHTINDENT | PFM_OFFSET | PFM_SPACEBEFORE | PFM_SPACEAFTER | PFM_LINESPACING;
        var tabs = new int[32];
        short tabCount = 0;
        if (tabStopTwips > 0) {
          mask |= PFM_TABSTOPS;
          tabCount = 1;
          tabs[0] = tabStopTwips;
        }
        var pf = new ParaFormat2 {
          cbSize = Marshal.SizeOf<ParaFormat2>(),
          dwMask = mask,
          dxStartIndent = startIndentTwips,
          dxRightIndent = 30,
          dxOffset = offsetTwips,
          cTabCount = tabCount,
          rgxTabs = tabs,
          dySpaceBefore = spaceBeforeTwips,
          dySpaceAfter = spaceAfterTwips,
          bLineSpacingRule = 5,
          dyLineSpacing = lineSpacingRule5
        };
        SendMessage(box.Handle, EM_SETPARAFORMAT, (IntPtr)1, ref pf);
      } catch { }
    }
    static readonly TimeSpan RxTimeout = TimeSpan.FromMilliseconds(250);
    static readonly Regex HtmlCommentRx = new Regex(@"<!--[\s\S]*?-->", RegexOptions.Compiled, RxTimeout);
    static readonly Regex DangerousBlockRx = new Regex(@"<(script|style|iframe|object|embed|svg|noscript|template)\b[^>]*>[\s\S]*?</\1>", RegexOptions.IgnoreCase | RegexOptions.Compiled, RxTimeout);
    static readonly Regex DangerousVoidRx = new Regex(@"<(script|style|iframe|object|embed|svg|img|picture|source|video|audio|input|form|meta|link)\b[^>]*/?>", RegexOptions.IgnoreCase | RegexOptions.Compiled, RxTimeout);
    static readonly Regex HtmlAnchorRx = new Regex(@"<a\b[^>]*\bhref\s*=\s*(?:""([^""]*)""|'([^']*)'|([^\s>]+))[^>]*>([\s\S]*?)</a>", RegexOptions.IgnoreCase | RegexOptions.Compiled, RxTimeout);
    static readonly Regex HtmlListItemOpenRx = new Regex(@"<li\b[^>]*>", RegexOptions.IgnoreCase | RegexOptions.Compiled, RxTimeout);
    static readonly Regex HtmlHeadingRx = new Regex(@"<h([1-6])\b[^>]*>([\s\S]*?)</h\1>", RegexOptions.IgnoreCase | RegexOptions.Compiled, RxTimeout);
    static readonly Regex HtmlBreakRx = new Regex(@"<(?:br\b[^>]*/?|/(?:p|div|li|tr|blockquote|section|article|summary|details|pre|ul|ol))>", RegexOptions.IgnoreCase | RegexOptions.Compiled, RxTimeout);
    static readonly Regex AnyHtmlTagRx = new Regex(@"</?[a-zA-Z][^>]*>", RegexOptions.Compiled, RxTimeout);

    static readonly Regex LinkedBadgeImgRx = new Regex(@"\[\s*!\[[^\]]*\]\([^)]*\)\s*\]\([^)]*\)", RegexOptions.Compiled, RxTimeout);
    static readonly Regex MarkdownImgRx = new Regex(@"!\[[^\]]*\]\([^)]*\)", RegexOptions.Compiled, RxTimeout);
    static readonly Regex MarkdownLinkRx = new Regex(@"\[([^\]]+)\]\(([^)\s]+)(?:\s+""[^""]*"")?\)", RegexOptions.Compiled, RxTimeout);
    static readonly Regex BoldRx = new Regex(@"\*\*(.+?)\*\*|__(.+?)__", RegexOptions.Compiled, RxTimeout);
    static readonly Regex ItalicRx = new Regex(@"(?<!\*)\*([^*\n]+)\*(?!\*)|(?<![\w_])_([^_\n]+)_(?![\w_])", RegexOptions.Compiled, RxTimeout);
    static readonly Regex StrikeRx = new Regex(@"~~(.+?)~~", RegexOptions.Compiled, RxTimeout);
    static readonly Regex InlineCodeRx = new Regex(@"`([^`\n]+)`", RegexOptions.Compiled, RxTimeout);
    static readonly Regex HeadingLineRx = new Regex(@"^\s{0,3}(#{1,6})\s+(.+?)\s*#*\s*$", RegexOptions.Compiled, RxTimeout);
    static readonly Regex QuoteLineRx = new Regex(@"^\s{0,3}>\s?(.*)$", RegexOptions.Compiled, RxTimeout);
    static readonly Regex BulletLineRx = new Regex(@"^(\s*)[-*+•]\s+(.+)$", RegexOptions.Compiled, RxTimeout);
    static readonly Regex OrderedLineRx = new Regex(@"^(\s*)(\d+)\.\s+(.+)$", RegexOptions.Compiled, RxTimeout);
    static readonly Regex OrderedBulletTextRx = new Regex(@"^(\d+\.)\s+(.*)$", RegexOptions.Compiled | RegexOptions.Singleline, RxTimeout);
    static readonly Regex HrLineRx = new Regex(@"^\s{0,3}(?:[-*_]\s*){3,}$", RegexOptions.Compiled, RxTimeout);
    static readonly Regex MultiSpaceRx = new Regex(@"[ \t]{2,}", RegexOptions.Compiled, RxTimeout);

    static string SafeReplace(Regex rx, string input, string replacement) {
      try { return rx.Replace(input, replacement); }
      catch (RegexMatchTimeoutException) { return input; }
    }

    static string SafeReplace(Regex rx, string input, MatchEvaluator evaluator) {
      try { return rx.Replace(input, evaluator); }
      catch (RegexMatchTimeoutException) { return input; }
    }

    static Match SafeMatch(Regex rx, string input) {
      try { return rx.Match(input); }
      catch (RegexMatchTimeoutException) { return Match.Empty; }
    }

    static bool SafeIsMatch(Regex rx, string input) {
      try { return rx.IsMatch(input); }
      catch (RegexMatchTimeoutException) { return false; }
    }

    static bool IsSafeHttpsUrl(string url) {
      return !string.IsNullOrWhiteSpace(url) &&
             Uri.TryCreate(url.Trim(), UriKind.Absolute, out var uri) &&
             uri.Scheme == Uri.UriSchemeHttps &&
             string.IsNullOrEmpty(uri.UserInfo);
    }

    static string CleanInline(string raw) {
      if (string.IsNullOrEmpty(raw)) return "";
      string s = SafeReplace(LinkedBadgeImgRx, raw, "");
      s = SafeReplace(MarkdownImgRx, s, "");
      s = SafeReplace(MarkdownLinkRx, s, m => {
        string label = (m.Groups[1].Value ?? "").Trim();
        string url = (m.Groups[2].Value ?? "").Trim();
        if (string.IsNullOrEmpty(label)) return IsSafeHttpsUrl(url) ? url : "";
        if (!IsSafeHttpsUrl(url)) return label;
        if (string.Equals(label, url, StringComparison.OrdinalIgnoreCase)) return label;
        return label;
      });
      s = SafeReplace(BoldRx, s, m => m.Groups[1].Success ? m.Groups[1].Value : m.Groups[2].Value);
      s = SafeReplace(StrikeRx, s, "$1");
      s = SafeReplace(InlineCodeRx, s, "$1");
      s = SafeReplace(ItalicRx, s, m => m.Groups[1].Success ? m.Groups[1].Value : m.Groups[2].Value);
      s = SafeReplace(AnyHtmlTagRx, s, "");
      s = WebUtility.HtmlDecode(s);
      s = s.Replace('\u00A0', ' ');
      s = SafeReplace(MultiSpaceRx, s, " ");
      return s.Trim();
    }

    static string PreCleanHtml(string raw) {
      string s = raw.Replace("\r\n", "\n").Replace("\r", "\n");
      s = SafeReplace(HtmlCommentRx, s, "");
      s = SafeReplace(DangerousBlockRx, s, "");
      s = SafeReplace(LinkedBadgeImgRx, s, "");
      s = SafeReplace(MarkdownImgRx, s, "");
      s = SafeReplace(HtmlHeadingRx, s, m => {
        int lvl = int.TryParse(m.Groups[1].Value, out int n) ? Math.Clamp(n, 1, 6) : 2;
        string inner = SafeReplace(AnyHtmlTagRx, m.Groups[2].Value, "").Trim();
        return inner.Length == 0 ? "\n" : "\n" + new string('#', lvl) + " " + inner + "\n";
      });
      s = SafeReplace(HtmlAnchorRx, s, m => {
        string href = m.Groups[1].Success ? m.Groups[1].Value : m.Groups[2].Success ? m.Groups[2].Value : m.Groups[3].Value;
        string inner = SafeReplace(AnyHtmlTagRx, m.Groups[4].Value, "").Trim();
        if (string.IsNullOrEmpty(inner)) return IsSafeHttpsUrl(href) ? href : "";
        return inner;
      });
      s = SafeReplace(DangerousVoidRx, s, "");
      s = SafeReplace(HtmlListItemOpenRx, s, "\n- ");
      s = SafeReplace(HtmlBreakRx, s, "\n");
      s = SafeReplace(AnyHtmlTagRx, s, "");
      s = WebUtility.HtmlDecode(s);
      return s;
    }

    public static IReadOnlyList<ReleaseNoteBlock> Parse(string raw, string emptyFallback = null) {
      var blocks = new List<ReleaseNoteBlock>();
      if (!string.IsNullOrWhiteSpace(raw)) {
        string cleaned = PreCleanHtml(raw);
        string[] lines = cleaned.Split('\n');
        bool inFence = false;
        var paraBuf = new StringBuilder();
        var quoteBuf = new StringBuilder();

        void FlushPara() {
          if (paraBuf.Length == 0) return;
          string t = CleanInline(paraBuf.ToString());
          paraBuf.Clear();
          if (t.Length > 0) blocks.Add(new ReleaseNoteBlock(ReleaseNoteBlockKind.Paragraph, t));
        }
        void FlushQuote() {
          if (quoteBuf.Length == 0) return;
          string t = CleanInline(quoteBuf.ToString());
          quoteBuf.Clear();
          if (t.Length > 0) blocks.Add(new ReleaseNoteBlock(ReleaseNoteBlockKind.Quote, t));
        }

        foreach (string rawLine in lines) {
          string trimmed = rawLine.Trim();
          if (trimmed.StartsWith("```", StringComparison.Ordinal)) {
            FlushPara();
            FlushQuote();
            inFence = !inFence;
            continue;
          }
          if (inFence) {
            string codeLine = rawLine.TrimEnd();
            if (codeLine.Length > 0) blocks.Add(new ReleaseNoteBlock(ReleaseNoteBlockKind.Paragraph, codeLine));
            continue;
          }
          if (trimmed.Length == 0 || SafeIsMatch(HrLineRx, trimmed)) {
            FlushPara();
            FlushQuote();
            continue;
          }
          var hm = SafeMatch(HeadingLineRx, rawLine);
          if (hm.Success) {
            FlushPara();
            FlushQuote();
            string text = CleanInline(hm.Groups[2].Value);
            if (text.Length > 0) {
              var kind = hm.Groups[1].Value.Length <= 2 ? ReleaseNoteBlockKind.Heading : ReleaseNoteBlockKind.SubHeading;
              blocks.Add(new ReleaseNoteBlock(kind, text));
            }
            continue;
          }
          var qm = SafeMatch(QuoteLineRx, rawLine);
          if (qm.Success) {
            FlushPara();
            string qPart = qm.Groups[1].Value.Trim();
            if (qPart.Length > 0) {
              if (quoteBuf.Length > 0) quoteBuf.Append(' ');
              quoteBuf.Append(qPart);
            }
            continue;
          }
          FlushQuote();
          var bm = SafeMatch(BulletLineRx, rawLine);
          if (bm.Success) {
            FlushPara();
            string item = CleanInline(bm.Groups[2].Value);
            if (item.Length > 0) {
              int indent = bm.Groups[1].Value.Length >= 2 ? 1 : 0;
              blocks.Add(new ReleaseNoteBlock(ReleaseNoteBlockKind.Bullet, item, indent));
            }
            continue;
          }
          var om = SafeMatch(OrderedLineRx, rawLine);
          if (om.Success) {
            FlushPara();
            string item = CleanInline(om.Groups[3].Value);
            if (item.Length > 0) {
              int indent = om.Groups[1].Value.Length >= 2 ? 1 : 0;
              blocks.Add(new ReleaseNoteBlock(ReleaseNoteBlockKind.Bullet, om.Groups[2].Value + ". " + item, indent));
            }
            continue;
          }
          // Standalone short section label ending with ':' (common in Russian GitHub releases like "Патчер:", "Подключение и DNS:")
          if (paraBuf.Length == 0 && trimmed.EndsWith(":", StringComparison.Ordinal) && trimmed.Length <= 48 && !trimmed.Contains("http", StringComparison.OrdinalIgnoreCase)) {
            string label = CleanInline(trimmed.TrimEnd(':'));
            if (label.Length > 0) {
              blocks.Add(new ReleaseNoteBlock(ReleaseNoteBlockKind.SubHeading, label));
              continue;
            }
          }
          if (paraBuf.Length > 0) paraBuf.Append(' ');
          paraBuf.Append(trimmed);
        }
        FlushPara();
        FlushQuote();
      }

      if (blocks.Count == 0) {
        string fb = string.IsNullOrWhiteSpace(emptyFallback) ? L.T("Описание релиза отсутствует.") : emptyFallback;
        blocks.Add(new ReleaseNoteBlock(ReleaseNoteBlockKind.Paragraph, fb));
      }
      return blocks;
    }

    public static string FormatPlainText(IReadOnlyList<ReleaseNoteBlock> blocks) {
      if (blocks == null || blocks.Count == 0) return "";
      var sb = new StringBuilder();
      for (int i = 0; i < blocks.Count; i++) {
        var b = blocks[i];
        if (i > 0) {
          bool needBlank = b.Kind == ReleaseNoteBlockKind.Heading ||
                           b.Kind == ReleaseNoteBlockKind.SubHeading ||
                           b.Kind == ReleaseNoteBlockKind.Quote ||
                           (b.Kind == ReleaseNoteBlockKind.Paragraph && blocks[i - 1].Kind != ReleaseNoteBlockKind.Paragraph);
          sb.Append(needBlank ? "\r\n\r\n" : "\r\n");
        }
        switch (b.Kind) {
          case ReleaseNoteBlockKind.Bullet:
            if (b.IndentLevel > 0) sb.Append("  ");
            if (SafeIsMatch(OrderedBulletTextRx, b.Text)) sb.Append(b.Text);
            else sb.Append("• ").Append(b.Text);
            break;
          default:
            sb.Append(b.Text);
            break;
        }
      }
      return sb.ToString();
    }

    public static string FormatPlainText(string raw, string emptyFallback = null) =>
      FormatPlainText(Parse(raw, emptyFallback));

    public static void RenderToRichTextBox(RichTextBox box, IReadOnlyList<ReleaseNoteBlock> blocks, float basePt = 8.25f, string emptyFallback = null, float scale = 1f) {
      if (box == null || box.IsDisposed) return;
      IReadOnlyList<ReleaseNoteBlock> effective = blocks;
      if (effective == null || effective.Count == 0) {
        string fb = string.IsNullOrWhiteSpace(emptyFallback) ? L.T("Описание релиза отсутствует.") : emptyFallback;
        effective = new[] { new ReleaseNoteBlock(ReleaseNoteBlockKind.Paragraph, fb) };
      }
      if (!box.IsHandleCreated) {
        box.Text = FormatPlainText(effective);
        return;
      }
      bool wasReadOnly = box.ReadOnly;
      box.SuspendLayout();
      try {
        box.ReadOnly = false;
        box.Text = string.Empty;
        box.Clear();
        float s = Math.Clamp(scale <= 0f ? 1f : scale, 0.5f, 4f);
        using var headFont = Theme.PaintFont(basePt + 0.5f, s, true);
        using var subFont = Theme.PaintFont(basePt, s, true);
        using var bodyFont = Theme.PaintFont(basePt, s, false);
        using var bulletFont = Theme.PaintFont(basePt, s, false);
        using var quoteFont = Theme.PaintItalicFont(basePt, s);

        void AppendStyled(string text, Font font, Color color) {
          box.SelectionStart = box.TextLength;
          box.SelectionLength = 0;
          box.SelectionFont = font;
          box.SelectionColor = color;
          box.AppendText(text);
        }

        float hdcDpi = 96f;
        try { using var mg = box.CreateGraphics(); hdcDpi = Math.Max(96f, mg.DpiX); } catch { }
        float twipScale = Math.Max(0.5f, s * 96f / hdcDpi);
        int Tw(int baseTwips) => Math.Max(0, (int)Math.Round(baseTwips * twipScale));
        int MinTabStop(string marker, Font markerFont, int fallbackTwips) {
          int px = TextRenderer.MeasureText(marker, markerFont, Size.Empty, TextFormatFlags.SingleLine | TextFormatFlags.NoPadding).Width;
          int needed = (int)Math.Ceiling((px + 5f * s) * 1440f / hdcDpi);
          return Math.Max(fallbackTwips, needed);
        }

        // Track per-paragraph ranges so ParaFormat2 applies clean hanging indents and uniform vertical spacing
        // without injecting empty blank lines that create awkward scroll stops.
        var paraFormats = new List<(int Start, int Length, int StartIndent, int Offset, int SpaceBefore, int SpaceAfter, int LineSpacing, int TabStop)>(effective.Count);

        for (int i = 0; i < effective.Count; i++) {
          var b = effective[i];
          if (b == null || string.IsNullOrWhiteSpace(b.Text)) continue;
          if (box.TextLength > 0) AppendStyled("\n", bodyFont, Theme.LogText);
          int paraStart = box.TextLength;
          var prevKind = i > 0 ? effective[i - 1]?.Kind : null;
          bool isFirst = paraStart == 0;

          bool spacious = basePt >= 8.5f;
          int ls = spacious ? 24 : 22;
          switch (b.Kind) {
            case ReleaseNoteBlockKind.Heading:
              AppendStyled(b.Text, headFont, Theme.Text);
              paraFormats.Add((paraStart, box.TextLength - paraStart, 0, 0, isFirst ? 0 : Tw(spacious ? 210 : 150), Tw(spacious ? 55 : 40), ls, 0));
              break;
            case ReleaseNoteBlockKind.SubHeading:
              AppendStyled(b.Text, subFont, Theme.HeaderBrand);
              int subBefore = isFirst ? 0 : (prevKind == ReleaseNoteBlockKind.Heading ? Tw(spacious ? 55 : 40) : Tw(spacious ? 120 : 95));
              paraFormats.Add((paraStart, box.TextLength - paraStart, 0, 0, subBefore, Tw(spacious ? 40 : 30), ls, 0));
              break;
            case ReleaseNoteBlockKind.Quote: {
              int startInd = Tw(50);
              int tab = MinTabStop("│", subFont, Tw(170));
              int off = Math.Max(Tw(120), tab - startInd);
              AppendStyled("│\t", subFont, Theme.MutedDim);
              AppendStyled(b.Text, quoteFont, Theme.TextSub);
              paraFormats.Add((paraStart, box.TextLength - paraStart, startInd, off, isFirst ? 0 : Tw(50), Tw(spacious ? 65 : 55), ls, startInd + off));
              break;
            }
            case ReleaseNoteBlockKind.Bullet: {
              int baseIndent = b.IndentLevel > 0 ? Tw(150) : 0;
              int hang = Tw(155);
              var om = SafeMatch(OrderedBulletTextRx, b.Text);
              if (om.Success) {
                string numPrefix = om.Groups[1].Value;
                string body = om.Groups[2].Value;
                AppendStyled(numPrefix + "\t", subFont, Theme.Muted);
                AppendStyled(body, bodyFont, Theme.LogText);
                hang = Math.Max(Tw(210), MinTabStop(numPrefix, subFont, Tw(210)));
              } else {
                AppendStyled("–\t", bulletFont, Theme.MutedDim);
                AppendStyled(b.Text, bodyFont, Theme.LogText);
                hang = Math.Max(hang, MinTabStop("–", bulletFont, hang));
              }
              paraFormats.Add((paraStart, box.TextLength - paraStart, baseIndent, hang, 0, Tw(spacious ? 52 : 38), ls, baseIndent + hang));
              break;
            }
            default:
              AppendStyled(b.Text, bodyFont, Theme.LogText);
              int pBefore = isFirst ? 0 : (prevKind == ReleaseNoteBlockKind.Quote ? Tw(60) : Tw(16));
              paraFormats.Add((paraStart, box.TextLength - paraStart, 0, 0, pBefore, Tw(spacious ? 60 : 45), ls, 0));
              break;
          }
        }

        foreach (var pf in paraFormats) {
          ApplyParagraphFormat(box, pf.Start, pf.Length, pf.StartIndent, pf.Offset, pf.SpaceBefore, pf.SpaceAfter, pf.LineSpacing, pf.TabStop);
        }
        box.SelectionStart = 0;
        box.SelectionLength = 0;
      } finally {
        box.ReadOnly = wasReadOnly;
        box.ResumeLayout(true);
      }
    }
  }

  // Embedded factual offline changelog for AGDNS (1.2.5.1 and uniformly formatted previous 1.2.x releases, no GitHub access required).
  internal static class AppChangelog {
    // Observation date of catalog 2026.12.28.1, not a publish date.
    public const string ReleaseDateRu = "28.12.2026";
    public const string ReleaseDateEn = "2026-12-28";

    public static string ReleaseDate => L.En ? ReleaseDateEn : ReleaseDateRu;

    public static string CurrentSummary() {
      if (L.En) {
        return "• Local build; 5 primary + 7 reserve (12 active)\n" +
               "• P31 ru.magicdns.ru in experimental reserve\n" +
               "• Cleanup; LIMITED_EVIDENCE, catalog checks 2026-12-28";
      }
      return "• Локально; 5 основных + 7 резервных (12 всего)\n" +
             "• P31 ru.magicdns.ru в экспериментальном резерве\n" +
             "• Очистка; LIMITED_EVIDENCE, замер каталога 28.12.2026";
    }

    public static IReadOnlyList<ReleaseNoteBlock> CurrentBlocks() {
      if (L.En) {
        return new[] {
          new ReleaseNoteBlock(ReleaseNoteBlockKind.Heading, "Version 1.2.5.1 — 2026-12-28"),
          new ReleaseNoteBlock(ReleaseNoteBlockKind.SubHeading, "DNS Catalog 2026.12.28.1 & Local Build"),
          new ReleaseNoteBlock(ReleaseNoteBlockKind.Bullet, "Catalog 2026.12.28.1 lists 5 primary + 7 reserve profiles (5 non-experimental + 7 experimental, 12 active); official MagicDNS backup node ru.magicdns.ru (P31) is in the experimental reserve. All active profiles keep LIMITED_EVIDENCE; 2026-12-28 is the catalog observation date (point-in-time DNS/TLS/HTTP checks), not a publish date, and availability varies by network."),
          new ReleaseNoteBlock(ReleaseNoteBlockKind.Bullet, "Completely removed excluded untrusted DNS entries and legacy references from the catalog, audit scripts, and active code paths; evaluated and declined dns.keyoneday.ru (TLS EOF on intermediary) and dns.gonestore.ru (NXDOMAIN) into pending. Reserve profile dns.malw.link (P1, TLS cert valid until 2027-01-08) stays unchanged pending owner decision."),
          new ReleaseNoteBlock(ReleaseNoteBlockKind.SubHeading, "Hotfix Hardening & Evidence Boundaries"),
          new ReleaseNoteBlock(ReleaseNoteBlockKind.Bullet, "UI scope unchanged: 5 tabs (Beta features inside Settings) and stable AGDNS updates only. Local build only; not published and no publish date is assigned."),
          new ReleaseNoteBlock(ReleaseNoteBlockKind.Bullet, "Patcher and local beta hardening: H14 stop-notice retention even on save error, PatcherJournal hardening (reparse checks, protected *.agdns.prev backups, bounded reads, ReceiptSession.Finish), version-mismatch twin handling, signed CLI version probe, per-copy approved plan rules, Release mutation gating, fail-closed upstream checks, log cleanup and compact tail rotation, bypass/URL validation, report scrubbing, and unsaved-edit prompts."),
          new ReleaseNoteBlock(ReleaseNoteBlockKind.Bullet, "Localization, profiles, CLI and updates: fixed duplicate key in Lang.cs (1405 pairs / 140 codes), added RU localization for the system connection summary in the UI, tightened --beta-native-host argument validation, updated CustomProfilesForm (dirty prompts, status layout, collision preservation and quarantine) and DarkListBox accessibility, refined Browser Inject no-change reporting and rollback records, 4-part HTTP 304 cache handling, and deferred extension wording."),
          new ReleaseNoteBlock(ReleaseNoteBlockKind.Bullet, "Verification status: H51 UI DPI captures passed (10/10 full + 4/4 targeted RU/EN at 96/192 DPI). Pending verification: isolated non-admin --self-test, FAST/STANDARD and engine PowerShell suites, full review of all captured screenshots, and live UAC/network/patching acceptance wait for a disposable profile, CI, or owner stand."),

          new ReleaseNoteBlock(ReleaseNoteBlockKind.Heading, "Version 1.2.5 — 2026-12-25"),
          new ReleaseNoteBlock(ReleaseNoteBlockKind.SubHeading, "Local Beta Center in Settings"),
          new ReleaseNoteBlock(ReleaseNoteBlockKind.Bullet, "Choose tools in Settings → Beta features (grouped into Safe and Advanced). Open Settings and diagnostics to adjust a connection, remove earlier experimental browser files, or save a report. AGDNS updates stay stable."),
          new ReleaseNoteBlock(ReleaseNoteBlockKind.Bullet, "Hid the direct-connection amber notice in Beta features while the master switch is off so disabled settings stay clear."),
          new ReleaseNoteBlock(ReleaseNoteBlockKind.SubHeading, "Patcher Stability & Safe Recovery"),
          new ReleaseNoteBlock(ReleaseNoteBlockKind.Bullet, "Added CLI (agy) 1.6.4+ x64 Go alignment-NOP variants (rcx-nop1..nop8) to agy-cli-region-1530-x64 so all 6 regional gates match cleanly across updates; added a verified non-elevated Medium-IL version probe (linked UAC token / SAFER fallback) so Google-signed agy.exe versions resolve even when AGDNS runs as administrator; shortened fallback rule labels and switched background patcher scans to sequential execution to cut peak RAM."),
          new ReleaseNoteBlock(ReleaseNoteBlockKind.Bullet, "Shared restore authorization across Scanner, Executor, GUI, and CLI refuses overwriting updated binaries during Patched, Applying, Restoring, or Failed phases; expected-destination SHA-256 is verified right before File.Replace. Unversioned builds fail closed with UnknownVersion even when signed."),
          new ReleaseNoteBlock(ReleaseNoteBlockKind.Bullet, "Multi-copy operations report the worst outcome (partial sibling never appears as full green success) and bind confirmation strictly to the reviewed copy list, version, rule, and short SHA-256."),
          new ReleaseNoteBlock(ReleaseNoteBlockKind.SubHeading, "DNS Bridge Ownership & Catalog 2026.12.24.1"),
          new ReleaseNoteBlock(ReleaseNoteBlockKind.Bullet, "Hosts conflict cleanup edits only targeted hostnames inside mixed lines, preserves IP/comments/order/duplicates/BOM/newlines, and retains .bak on readback mismatch. PartialStrip NRPT and DoH rollback verify full policy fields and case-sensitive DoH path/query under one shared normalization contract."),
          new ReleaseNoteBlock(ReleaseNoteBlockKind.Bullet, "Built-in catalog refreshed from live probes (2026-12-24): 5 primary and 6 distinct reserve profiles (20 full target domains: 4 core + 2 Gemini + 14 browser zones). Retired flapping doh.dagami.ru:2053, updated dead dns.dagami.ru pin to the live shared Dagami ingress, and reordered live sync.bezmezhau.com pin first."),

          new ReleaseNoteBlock(ReleaseNoteBlockKind.Heading, "Version 1.2.4.2 — 2026-12-16"),
          new ReleaseNoteBlock(ReleaseNoteBlockKind.SubHeading, "1-Click Auto-Update & Opt-In Beta Channel"),
          new ReleaseNoteBlock(ReleaseNoteBlockKind.Bullet, "Checks for updates every 6 hours (with ETag HTTP 304 caching plus a rate-limit-free github.com web fallback when api.github.com returns 403/429 or 5xx), and also after system resume from sleep or restoring from the tray."),
          new ReleaseNoteBlock(ReleaseNoteBlockKind.Bullet, "Added an interactive in-window update banner with 1-click direct download and installation (no forced GitHub browser redirects), live progress bar, What's new dialog, dismiss button, and a calm tray notification when minimized."),
          new ReleaseNoteBlock(ReleaseNoteBlockKind.Bullet, "Hardened direct downloads with SHA256SUMS.txt priority plus GitHub asset.digest fallback, bounded network retry, safe local save flow for write-protected folders, opt-in Stable / Beta channel switching (main-repo Pre-Releases out of the box plus optional AGDNS-beta mirror and explicit Beta → Stable return), and 4-part/prerelease version support in CI."),
          new ReleaseNoteBlock(ReleaseNoteBlockKind.SubHeading, "DNS Reliability & Antigravity End-to-End Hardening"),
          new ReleaseNoteBlock(ReleaseNoteBlockKind.Bullet, "Fixed APPLY_FAILED_ROLLED_BACK: NRPT_NOT_EFFECTIVE race condition on connect/reconnect: Apply-State now performs bounded settle-retries for Windows Dnscache effective NRPT propagation and DoH auto-upgrade warmup, adds native Win32 DnsFlushResolverCache fallback, and supports 4-part WriterVersion values (1.2.4.2)."),
          new ReleaseNoteBlock(ReleaseNoteBlockKind.Bullet, "Closed silent DNS bypass blind spots in Diagnostics (Doctor): detects IPv6 (AAAA) leaks bypassing the IPv4 bridge, checks real-OS resolution and TLS for cloudcode-pa.googleapis.com alongside the primary Antigravity host, flags direct-Google routing or failed secondary intermediary IPs, warns when Antigravity processes started before the bridge connected, and clarifies system PAC/HTTP_PROXY/HTTPS_PROXY overrides."),
          new ReleaseNoteBlock(ReleaseNoteBlockKind.Bullet, "Hardened fallback & coexistence: Alternative hosts mode (AltHosts) now opportunistically resolves and pins validated Antigravity production hosts (cloudcode-pa.googleapis.com, antigravity-pa.googleapis.com, antigravity.googleapis.com, antigravity-unleash.goog, antigravity.google); Zapret exclusions include resolved intermediary IPs and core Antigravity hosts; Interference detects GoodbyeDPI/ByeDPI/sing-box/Clash/WARP/AdGuard/YogaDNS/dnscrypt; sync.bezmezhau.com carries dual verified pins, and post-connect logs warn if Antigravity is already running."),
          new ReleaseNoteBlock(ReleaseNoteBlockKind.Bullet, "Browser Inject admission & faster restore: fixed ADMISSION_DENIED for elevated browser-inject/browser-rollback actions, raised restore/UAC budgets, skipped unnecessary NetSecurity loading when no AGDNS firewall rules exist, cached NRPT rule fingerprints per observation, and added settle-retries against stale Dnscache effective policy reads when removing owned DoH entries."),
          new ReleaseNoteBlock(ReleaseNoteBlockKind.Bullet, "Honest recovery errors & rotating SNI pools: unmasked concrete restore failures instead of hiding them under RESTORE_UNCONFIRMED (with full diagnostic log output), refined RecoveryAuthority to check owned rule drift, capped Prepare preflight sub-budgets with direct admin execution, and added TLS-verified rotating SNI pool support across Apply-State, HealthMonitor, Doctor, Benchmark, and Windows 10 Plain DNS."),
          new ReleaseNoteBlock(ReleaseNoteBlockKind.Bullet, "Resilient DoH/IPv6 failover & recovery UX: isolated IPv4 DoH validation from AAAA SERVFAIL/timeouts, enabled automatic provider failover on TARGET_TLS_FAILURE, added a post-UAC retry for single-IP drops on dual-IP profiles, added a Doctor warning for non-443 DoH ports on Windows 11, fixed Doctor TLS routing and subtitle click-to-instruction, and simplified recovery instructions into clear step-by-step guidance."),

          new ReleaseNoteBlock(ReleaseNoteBlockKind.Heading, "Version 1.2.4.1 — 2026-12-16"),
          new ReleaseNoteBlock(ReleaseNoteBlockKind.SubHeading, "Resilient Patcher for Antigravity, IDE & CLI"),
          new ReleaseNoteBlock(ReleaseNoteBlockKind.Bullet, "Antigravity 2.40+/2.41+ (language_server.exe): complete 4-site rule (PersonalAuthValidator.Validate, checkFreeTierEligibility, unified sentinel choice, and equal-length protobuf/JSON eligibility field rename) plus an architecture-independent universal fallback rule (x64/arm64) that survives Go codegen changes across future updates."),
          new ReleaseNoteBlock(ReleaseNoteBlockKind.Bullet, "CLI (agy) 1.5.30+/1.5.31+ and Antigravity IDE hub (~/.gemini/bin/agy.exe): new 6-site rule adding unified sentinel choice and protobuf/JSON eligibility field rename, plus a universal x64/arm64 fallback rule and tiered Google-signed Admin-mode selection."),
          new ReleaseNoteBlock(ReleaseNoteBlockKind.Bullet, "Antigravity IDE (main.js): added resilient .ineligibleTiers fallback rule alongside the primary rule, plus product.json nameShort support for Electron cache cleanup."),
          new ReleaseNoteBlock(ReleaseNoteBlockKind.SubHeading, "Patch Tab UX & Launch Resilience"),
          new ReleaseNoteBlock(ReleaseNoteBlockKind.Bullet, "Running-process preflight: before applying or restoring a patch, AGDNS checks Antigravity Desktop, IDE, language_server, agy.exe, and updater processes, offering graceful close, explicit confirmation before force close, manual re-check, or cancel without touching AGDNS or unrelated apps."),
          new ReleaseNoteBlock(ReleaseNoteBlockKind.Bullet, "Upgrade detection & transparent backups: installations patched by 1.2.4 are flagged for Restore original → Apply instead of appearing up to date; the Details pane and confirmations show the SHA-256 backup path, and patch errors offer a redacted diagnostics report."),
          new ReleaseNoteBlock(ReleaseNoteBlockKind.Bullet, "Portable launch compatibility: clear notices when launched directly from an unextracted ZIP, network UNC share, or unwritable directory; safe %LOCALAPPDATA% fallback, automatic recovery from corrupted config/journal files, off-screen window recentering, and default English UI on non-Russian locales."),

          new ReleaseNoteBlock(ReleaseNoteBlockKind.Heading, "Version 1.2.4 — 2026-12-14"),
          new ReleaseNoteBlock(ReleaseNoteBlockKind.SubHeading, "Browser DNS & Reversible Inject"),
          new ReleaseNoteBlock(ReleaseNoteBlockKind.Bullet, "Reversible Browser Policy Inject (no MITM/Root CA): dynamic HKLM policies for Chrome, Edge, Brave, Yandex, Vivaldi, Chromium, Thorium; Smart Split excluded-domains for Firefox & Gecko forks; closed-process atomic Local State patch for Opera / Opera GX with automatic rollback on disconnect."),
          new ReleaseNoteBlock(ReleaseNoteBlockKind.Bullet, "Fixed BuiltInDnsClientEnabled=0 false Follows, added CityHash64 multi-install Firefox profile matching, Opera custom_servers/VPN, Edge Secure Network, Yandex DNSCrypt, and UserChoice default browser ordering."),
          new ReleaseNoteBlock(ReleaseNoteBlockKind.Bullet, "Expanded Google/AI catalog from 5 to 14 NRPT suffixes (.google.dev, .goog, .withgoogle.com, .deepmind.com, .ai.studio, .ai.dev, .gvt1.com, .ggpht.com, .recaptcha.net) with honest green Verified checkmark on the Browser tile."),
          new ReleaseNoteBlock(ReleaseNoteBlockKind.SubHeading, "Typography & UI Polish"),
          new ReleaseNoteBlock(ReleaseNoteBlockKind.Bullet, "Embedded custom AGDNS Sans typeface family (Regular, Medium, SemiBold, Italic) built from official SIL OFL 1.1 Google Sans with full Cyrillic/Latin coverage, tuned Windows GDI/ClearType vertical metrics, and native geometric UI glyphs."),
          new ReleaseNoteBlock(ReleaseNoteBlockKind.Bullet, "Fixed typographic baseline alignment for latency units (ms) across Benchmark table and Bridge telemetry cards at 96–192 DPI."),
          new ReleaseNoteBlock(ReleaseNoteBlockKind.Bullet, "Polished Details and Browser overlays to align cleanly with the Bridge hero edge, refined titlebar spacing, Settings language pill proportions, and dark-mode placeholder rendering and single-frame list styling in Custom DNS Profiles."),

          new ReleaseNoteBlock(ReleaseNoteBlockKind.Heading, "Version 1.2.3 — 2026-12-13"),
          new ReleaseNoteBlock(ReleaseNoteBlockKind.SubHeading, "Patcher Engine & Compatibility"),
          new ReleaseNoteBlock(ReleaseNoteBlockKind.Bullet, "Added Antigravity 2.40+ and CLI (agy) 1.5.30+ support with generalized structural masks, per-site variants, and no artificial MaxVersion caps."),
          new ReleaseNoteBlock(ReleaseNoteBlockKind.Bullet, "Fixed post-operation patchCts self-cancellation and DeepScanCache invalidation so status, badges, and buttons refresh immediately after apply, restore, browse, or copy switch."),
          new ReleaseNoteBlock(ReleaseNoteBlockKind.Bullet, "Prioritized active target scanning with background refresh for secondary targets, twin-copy SHA fast-path, and shared mask memoization on 230–300 MB binaries."),
          new ReleaseNoteBlock(ReleaseNoteBlockKind.Bullet, "Fixed administrator-mode scanning for Google LLC signed agy.exe without launching elevated child executables."),
          new ReleaseNoteBlock(ReleaseNoteBlockKind.Bullet, "Expanded cross-PC discovery (Squirrel app-*, App Paths, HKCU/HKLM 64+32 Uninstall, WinGet, Chocolatey, IDE-bundled binaries) and added file/folder selection in Browse."),
          new ReleaseNoteBlock(ReleaseNoteBlockKind.SubHeading, "Updates & Dialogs"),
          new ReleaseNoteBlock(ReleaseNoteBlockKind.Bullet, "Fixed GitHub Releases update checker URL (Antigravity-Gemini-DNS) while keeping forward compatibility with the AGDNS slug and safe redirects."),
          new ReleaseNoteBlock(ReleaseNoteBlockKind.Bullet, "Fixed CompactDialog text/button overlap across 96–192 DPI (RU/EN), ProviderConsentForm 36/64 button proportions, and Patcher tab icons, tab order, and honest status copy."),

          new ReleaseNoteBlock(ReleaseNoteBlockKind.Heading, "Version 1.2.2 — 2026-12-08"),
          new ReleaseNoteBlock(ReleaseNoteBlockKind.SubHeading, "Interface & UX"),
          new ReleaseNoteBlock(ReleaseNoteBlockKind.Bullet, "Unified dark theme, understated AGDNS 1.2.2 titlebar, and UI animations toggle in Settings."),
          new ReleaseNoteBlock(ReleaseNoteBlockKind.Bullet, "Stabilized Bridge layout, expanded Benchmark table, and clearer Patcher technical details."),
          new ReleaseNoteBlock(ReleaseNoteBlockKind.Bullet, "Redesigned About tab with open visual hierarchy and a dedicated offline changelog screen."),
          new ReleaseNoteBlock(ReleaseNoteBlockKind.SubHeading, "Updates"),
          new ReleaseNoteBlock(ReleaseNoteBlockKind.Bullet, "Checks GitHub Releases on launch and every 12 hours with ETag (HTTP 304) and request deduplication."),
          new ReleaseNoteBlock(ReleaseNoteBlockKind.Bullet, "Verifies disk space, SHA-256, x64 PE format, and version before atomic self-update with rollback."),
          new ReleaseNoteBlock(ReleaseNoteBlockKind.Bullet, "Clean offline Markdown/HTML rendering for GitHub Release Notes without loading external content."),
          new ReleaseNoteBlock(ReleaseNoteBlockKind.SubHeading, "DNS Bridge & Diagnostics"),
          new ReleaseNoteBlock(ReleaseNoteBlockKind.Bullet, "Security-audited DNS catalog: 7 primary profiles (Tier A + selected Tier B), 10 reserve mirrors, and retirement of excluded/quarantined entries."),
          new ReleaseNoteBlock(ReleaseNoteBlockKind.Bullet, "Custom DNS/DoH profiles in Settings and CLI (custom-profiles.json) with L1–L4 checks, import, and export."),
          new ReleaseNoteBlock(ReleaseNoteBlockKind.Bullet, "Multi-layer L1–L5 diagnostics detecting Google anti-bot (/sorry) and HTTP 429 with ranking demotion."),
          new ReleaseNoteBlock(ReleaseNoteBlockKind.Bullet, "Hosts-aware ALT_HOSTS_ACTIVE checks, Zapret WAL transactions, and stricter NRPT/hosts/Firewall ownership."),
          new ReleaseNoteBlock(ReleaseNoteBlockKind.SubHeading, "Patcher"),
          new ReleaseNoteBlock(ReleaseNoteBlockKind.Bullet, "Added CLI (agy) 1.5.25+ rule and paired ~/.gemini/bin/agy.exe synchronization for Antigravity IDE."),
          new ReleaseNoteBlock(ReleaseNoteBlockKind.Bullet, "Streaming SHA-256 scanning (−42% peak RAM) and accurate Authenticode signature status."),
          new ReleaseNoteBlock(ReleaseNoteBlockKind.SubHeading, "Stability"),
          new ReleaseNoteBlock(ReleaseNoteBlockKind.Bullet, "User-scoped IPC v2 (DACL/MIC), fail-closed journal/backup protection, and full RU/EN parity."),

          new ReleaseNoteBlock(ReleaseNoteBlockKind.Heading, "Version 1.2.1 — 2026-12-03"),
          new ReleaseNoteBlock(ReleaseNoteBlockKind.SubHeading, "Engine & Stability"),
          new ReleaseNoteBlock(ReleaseNoteBlockKind.Bullet, "Hardened CAS journal I/O against antivirus locks and added OS BootId tracking."),
          new ReleaseNoteBlock(ReleaseNoteBlockKind.Bullet, "Fixed NRPT, hosts, and Windows Firewall rollback; added Zapret 2 (winws2.exe) support."),
          new ReleaseNoteBlock(ReleaseNoteBlockKind.SubHeading, "Performance & Build"),
          new ReleaseNoteBlock(ReleaseNoteBlockKind.Bullet, "Reduced portable EXE size by 61.5% with selective ReadyToRun and lower RAM usage."),

          new ReleaseNoteBlock(ReleaseNoteBlockKind.Heading, "Version 1.2.0 — 2026-12-02"),
          new ReleaseNoteBlock(ReleaseNoteBlockKind.SubHeading, "Core Features"),
          new ReleaseNoteBlock(ReleaseNoteBlockKind.Bullet, "Added built-in client Patcher (Antigravity, IDE, CLI), GitHub self-updater, and conflict resolver."),
          new ReleaseNoteBlock(ReleaseNoteBlockKind.Bullet, "Added partial bridge mode, ALT_HOSTS_ACTIVE fallback, and optional elevated startup.")
        };
      }
      return new[] {
        new ReleaseNoteBlock(ReleaseNoteBlockKind.Heading, "Версия 1.2.5.1 — 28.12.2026"),
        new ReleaseNoteBlock(ReleaseNoteBlockKind.SubHeading, "Каталог DNS 2026.12.28.1 и локальная сборка"),
        new ReleaseNoteBlock(ReleaseNoteBlockKind.Bullet, "Каталог 2026.12.28.1 содержит 5 основных + 7 резервных профилей (5 неэкспериментальных + 7 экспериментальных, всего 12 активных); официальный резервный узел MagicDNS ru.magicdns.ru (P31) добавлен в экспериментальный резерв. У всех активных профилей сохранён уровень LIMITED_EVIDENCE; 28.12.2026 — дата наблюдения каталога (разовые проверки DNS/TLS/HTTP), а не дата публикации, доступность зависит от сети."),
        new ReleaseNoteBlock(ReleaseNoteBlockKind.Bullet, "Полностью удалены исключённые ненадёжные записи DNS и устаревшие упоминания из каталога, скриптов аудита и рабочего кода; кандидаты dns.keyoneday.ru (TLS EOF на сервере-посреднике) и dns.gonestore.ru (NXDOMAIN) отклонены и зафиксированы в pending. Резервный профиль dns.malw.link (P1, сертификат TLS до 08.01.2027) оставлен без изменений на решение владельца."),
        new ReleaseNoteBlock(ReleaseNoteBlockKind.SubHeading, "Исправления hotfix и границы проверки"),
        new ReleaseNoteBlock(ReleaseNoteBlockKind.Bullet, "Состав интерфейса не менялся: 5 вкладок («Бета-функции» внутри «Настроек») и только стабильные обновления AGDNS. Локальная сборка; не опубликована, дата публикации не назначена."),
        new ReleaseNoteBlock(ReleaseNoteBlockKind.Bullet, "Укрепление патчера и локальных бета-служб: H14 (удержание уведомления об остановке даже при сбое сохранения), укрепление PatcherJournal (проверки reparse-точек, защита *.agdns.prev, ограниченные чтения, ReceiptSession.Finish), проверка несовпадения версий копий, чтение версии подписанного CLI, правила плана по каждой копии, запрет мутаций в Release, fail-closed проверка upstream, очистка и ротация компактного журнала, валидация URL и обхода, очистка отчётов от путей и предупреждения о несохранённых правках."),
        new ReleaseNoteBlock(ReleaseNoteBlockKind.Bullet, "Локализация, профили, CLI и обновления: устранён дубль ключа в Lang.cs (1405 пар / 140 кодов), добавлена RU-локализация сводки системного подключения в интерфейсе, ужесточена проверка аргументов --beta-native-host, доработаны CustomProfilesForm (запрос о несохранённых правках, отступ строки статуса, сохранение коллизий и карантин) и доступность DarkListBox, уточнены статус без изменений и сохранение отката в Browser Inject, учёт 4-компонентной версии при HTTP 304 и формулировки отложенного расширения."),
        new ReleaseNoteBlock(ReleaseNoteBlockKind.Bullet, "Статус проверки: снимки DPI H51 пройдены (10/10 полный + 4/4 целевой RU/EN на 96/192 DPI). Ожидают проверки: изолированные неадминистративные --self-test, FAST/STANDARD и PowerShell-тесты движка, полный ручной просмотр всех скриншотов и живая приёмка UAC/сети/патчинга — ждут одноразового профиля, CI или стенда владельца."),

        new ReleaseNoteBlock(ReleaseNoteBlockKind.Heading, "Версия 1.2.5 — 25.12.2026"),
        new ReleaseNoteBlock(ReleaseNoteBlockKind.SubHeading, "Локальный бета-центр в Настройках"),
        new ReleaseNoteBlock(ReleaseNoteBlockKind.Bullet, "Выберите нужные функции в «Настройках» → «Бета-функции» (разделы «Безопасные» и «Для опытных»). Кнопка «Настроить и проверить» открывает параметры подключения, удаление прежних экспериментальных файлов браузера и отчёт. AGDNS получает только стабильные обновления."),
        new ReleaseNoteBlock(ReleaseNoteBlockKind.Bullet, "Предупреждение о прямом подключении в «Бета-функциях» скрывается, когда общий переключатель выключен."),
        new ReleaseNoteBlock(ReleaseNoteBlockKind.SubHeading, "Надёжность патчера и безопасное восстановление"),
        new ReleaseNoteBlock(ReleaseNoteBlockKind.Bullet, "В правило agy-cli-region-1530-x64 добавлены варианты выравнивающих NOP Go (rcx-nop1..nop8) для CLI (agy) 1.6.4+ (все 6 участков совпадают при обновлениях без перехода на запасное переименование поля); добавлено безопасное чтение версии подписанного Google LLC agy.exe через подтверждённый не-повышенный Medium-IL токен (связанный UAC-токен / SAFER) при запуске AGDNS от имени администратора; сокращены подписи запасных правил, а фоновое сканирование переведено на последовательный обход для снижения расхода памяти."),
        new ReleaseNoteBlock(ReleaseNoteBlockKind.Bullet, "Единая проверка допуска восстановления для сканера, исполнителя, GUI и CLI запрещает перезапись обновлённых файлов из фаз Patched, Applying, Restoring и Failed; целевой SHA-256 сверяется прямо перед File.Replace. Неизвестная версия отклоняется с UnknownVersion даже при наличии подписи."),
        new ReleaseNoteBlock(ReleaseNoteBlockKind.Bullet, "Многокопийные операции возвращают худший исход (частичный патч дочерней копии не показывается как полный зелёный успех) и привязывают подтверждение к точному списку копий, версии, правилу и краткому SHA-256."),
        new ReleaseNoteBlock(ReleaseNoteBlockKind.SubHeading, "Владение DNS-политикой и каталог 2026.12.24.1"),
        new ReleaseNoteBlock(ReleaseNoteBlockKind.Bullet, "Очистка конфликтов hosts убирает только целевые имена в смешанных строках, сохраняет IP, комментарии, порядок, дубли, BOM и переводы строк, а также удерживает .bak при ошибке чтения. Откат PartialStrip NRPT и DoH проверяет все поля политики и регистр пути/query DoH по единому контракту."),
        new ReleaseNoteBlock(ReleaseNoteBlockKind.Bullet, "Каталог обновлён по живому замеру (24.12.2026): 5 основных и 6 резервных профилей (20 доменов полного охвата: 4 базовых + 2 Gemini + 14 браузерных зон). Нестабильный doh.dagami.ru:2053 перенесён в retired, для dns.dagami.ru обновлён адрес на рабочий узел Dagami, для sync.bezmezhau.com актуализирован приоритетный live-адрес."),

        new ReleaseNoteBlock(ReleaseNoteBlockKind.Heading, "Версия 1.2.4.2 — 16.12.2026"),
        new ReleaseNoteBlock(ReleaseNoteBlockKind.SubHeading, "Автообновление в 1 клик и бета-канал"),
        new ReleaseNoteBlock(ReleaseNoteBlockKind.Bullet, "Автопроверка обновлений каждые 6 часов (с ETag HTTP 304 и резервным чтением веб-страниц github.com без лимитов API при ответах 403/429 или 5xx), а также при выходе ПК из сна и разворачивании окна из трея."),
        new ReleaseNoteBlock(ReleaseNoteBlockKind.Bullet, "Добавлена интерактивная плашка обновления прямо в окне: прямая загрузка и установка в 1 клик без перехода на GitHub в браузере, живой прогресс-бар с отменой, «Что нового», скрытие «×» и спокойное уведомление в трее при свёрнутом окне."),
        new ReleaseNoteBlock(ReleaseNoteBlockKind.Bullet, "Усилена прямая загрузка: приоритет SHA256SUMS.txt с резервом по GitHub asset.digest, безопасный повтор при обрыве сети, локальное сохранение проверенного AGDNS.exe для защищённых папок, opt-in переключение канала «Релиз / Бета» (GitHub Pre-Release основного репозитория из коробки, опциональное зеркало AGDNS-beta и явный возврат Бета → Релиз), а также поддержка 4-значных и prerelease-версий в CI."),
        new ReleaseNoteBlock(ReleaseNoteBlockKind.SubHeading, "Надёжность DNS-моста и полная работа Antigravity"),
        new ReleaseNoteBlock(ReleaseNoteBlockKind.Bullet, "Исправлена гонка APPLY_FAILED_ROLLED_BACK: NRPT_NOT_EFFECTIVE при подключении и переподключении: Apply-State выполняет ограниченные повторные проверки применения NRPT-политики и прогрева Windows DoH, добавлен нативный сброс кэша DnsFlushResolverCache и поддержка 4-значного WriterVersion (1.2.4.2)."),
        new ReleaseNoteBlock(ReleaseNoteBlockKind.Bullet, "Закрыты слепые зоны диагностики (Doctor): выявление утечек IPv6 (AAAA) мимо IPv4-моста, реальная проверка системного резолва и TLS для cloudcode-pa.googleapis.com и основного домена Antigravity, обнаружение прямого выхода в Google или недоступного второго сервера-посредника, предупреждение о запущенном до включения моста Antigravity и явное указание влияния PAC и HTTP_PROXY/HTTPS_PROXY."),
        new ReleaseNoteBlock(ReleaseNoteBlockKind.Bullet, "Усилена совместимость и запасной режим: AltHosts при активном Core дополнительно проверяет и закрепляет cloudcode-pa.googleapis.com, antigravity-pa.googleapis.com, antigravity.googleapis.com, antigravity-unleash.goog и antigravity.google; исключения Zapret включают адреса серверов-посредников и домены Antigravity; расширена детекция DPI/VPN/DNS-утилит (GoodbyeDPI, ByeDPI, sing-box, Clash, WARP, AdGuard, YogaDNS, dnscrypt); для sync.bezmezhau.com добавлены оба живых пина, а после подключения AGDNS предупреждает, если Antigravity нужно перезапустить."),
        new ReleaseNoteBlock(ReleaseNoteBlockKind.Bullet, "Допуск Browser Inject и быстрый откат: исправлена ошибка ADMISSION_DENIED при запуске browser-inject и browser-rollback через UAC, увеличены таймауты отката и UAC, убрана лишняя загрузка модуля NetSecurity при отсутствии правил Firewall AGDNS, добавлено кэширование отпечатков NRPT и повторная проверка при удалении собственных записей DoH."),
        new ReleaseNoteBlock(ReleaseNoteBlockKind.Bullet, "Честные причины отказа и ротация SNI-пулов: конкретные ошибки восстановления больше не скрываются под RESTORE_UNCONFIRMED (с записью сырого ответа в лог), RecoveryAuthority учитывает дрейф собственных правил, перераспределён бюджет Prepare с прямым выполнением под администратором, а ротирующиеся SNI-пулы подтверждаются через TLS 443 во всех пяти контурах (Apply-State, HealthMonitor, Doctor, Benchmark, Windows 10 Plain DNS)."),
        new ReleaseNoteBlock(ReleaseNoteBlockKind.Bullet, "Устойчивость DoH/IPv6, автопереключение и понятное восстановление: проверка IPv4 DoH защищена от сбоев AAAA, добавлено автопереключение при TARGET_TLS_FAILURE, короткий повтор при разовом дропе одного из двух IP после UAC, предупреждение Doctor для нестандартных портов DoH на Windows 11, точная маршрутизация TLS в Doctor, повторное открытие инструкции по клику и переработанный пошаговый текст восстановления."),

        new ReleaseNoteBlock(ReleaseNoteBlockKind.Heading, "Версия 1.2.4.1 — 16.12.2026"),
        new ReleaseNoteBlock(ReleaseNoteBlockKind.SubHeading, "Устойчивый патчер для Antigravity, IDE и CLI"),
        new ReleaseNoteBlock(ReleaseNoteBlockKind.Bullet, "Antigravity 2.40+/2.41+ (language_server.exe): полное правило из 4 участков (PersonalAuthValidator.Validate, checkFreeTierEligibility, unified sentinel choice и равнодлинное переименование protobuf/JSON-поля ineligible) плюс универсальное запасное правило без кодовых сигнатур (x64/arm64), устойчивое к будущим обновлениям."),
        new ReleaseNoteBlock(ReleaseNoteBlockKind.Bullet, "CLI (agy) 1.5.30+/1.5.31+ и hub-сервер Antigravity IDE (~/.gemini/bin/agy.exe): новое правило из 6 участков (добавлены unified sentinel choice и переименование protobuf/JSON-поля), универсальное запасное правило x64/arm64 и приоритетный отбор в режиме администратора."),
        new ReleaseNoteBlock(ReleaseNoteBlockKind.Bullet, "Antigravity IDE (main.js): добавлено запасное правило переименования .ineligibleTiers на случай изменения основной сигнатуры и поддержка product.json nameShort при очистке кэша Electron."),
        new ReleaseNoteBlock(ReleaseNoteBlockKind.SubHeading, "Удобство вкладки «Патч» и устойчивый запуск"),
        new ReleaseNoteBlock(ReleaseNoteBlockKind.Bullet, "Предпроверка запущенных процессов: перед применением и восстановлением патча AGDNS проверяет Antigravity Desktop, IDE, language_server, agy.exe и установщик, предлагая мягкое закрытие, отдельное подтверждение принудительного завершения, повторную проверку или отмену."),
        new ReleaseNoteBlock(ReleaseNoteBlockKind.Bullet, "Обновление со старых патчей и прозрачные бэкапы: установки от 1.2.4 переводятся в режим «Восстановить оригинал» → «Применить»; в подробностях и подтверждениях показан путь к SHA-256 бэкапу, а при ошибках доступен обезличенный отчёт диагностики."),
        new ReleaseNoteBlock(ReleaseNoteBlockKind.Bullet, "Совместимость portable-сборки: понятные предупреждения при запуске из нераспакованного ZIP, сетевой папки или каталога только для чтения; безопасный fallback %LOCALAPPDATA%, восстановление при битом конфиге/журнале, возврат окна с отключённого монитора и английский язык по умолчанию для нерусских локалей."),

        new ReleaseNoteBlock(ReleaseNoteBlockKind.Heading, "Версия 1.2.4 — 14.12.2026"),
        new ReleaseNoteBlock(ReleaseNoteBlockKind.SubHeading, "DNS браузеров и Browser Inject"),
        new ReleaseNoteBlock(ReleaseNoteBlockKind.Bullet, "Обратимый Browser Inject (без MITM/Root CA): динамические политики HKLM для Chrome, Edge, Brave, Yandex, Vivaldi, Chromium, Thorium; Smart Split для Firefox и Gecko-форков; атомарный патч Local State для закрытой Opera / GX с автооткатом."),
        new ReleaseNoteBlock(ReleaseNoteBlockKind.Bullet, "Исправлен баг BuiltInDnsClientEnabled=0, добавлен CityHash64 для нескольких Firefox, детекция Opera custom_servers/VPN, Edge Secure Network, Yandex DNSCrypt и браузера по умолчанию (UserChoice)."),
        new ReleaseNoteBlock(ReleaseNoteBlockKind.Bullet, "Каталог Google/AI расширен с 5 до 14 NRPT-суффиксов (.google.dev, .goog, .withgoogle.com, .deepmind.com, .ai.studio, .ai.dev, .gvt1.com, .ggpht.com, .recaptcha.net); честная зелёная галочка на плитке «Браузер»."),
        new ReleaseNoteBlock(ReleaseNoteBlockKind.SubHeading, "Типографика и полировка UI"),
        new ReleaseNoteBlock(ReleaseNoteBlockKind.Bullet, "Встроен собственный шрифт AGDNS Sans (Regular, Medium, SemiBold, Italic) на базе официального SIL OFL 1.1 Google Sans: полная кириллица и латиница, выверенные метрики Windows GDI/ClearType и нативные геометрические UI-глифы."),
        new ReleaseNoteBlock(ReleaseNoteBlockKind.Bullet, "Исправлено выравнивание базовой линии единиц измерения («мс» / «ms») в таблице «Замер» и карточке телеметрии на 96–192 DPI."),
        new ReleaseNoteBlock(ReleaseNoteBlockKind.Bullet, "Улучшена компоновка оверлеев «Подробнее» и выбора браузера, интервал версии в заголовке, пропорции переключателя языка в Настройках, отображение подсказок ввода и единая рамка списка в «Свои DNS-профили»."),

        new ReleaseNoteBlock(ReleaseNoteBlockKind.Heading, "Версия 1.2.3 — 13.12.2026"),
        new ReleaseNoteBlock(ReleaseNoteBlockKind.SubHeading, "Патчер и совместимость"),
        new ReleaseNoteBlock(ReleaseNoteBlockKind.Bullet, "Поддержка Antigravity 2.40+ и CLI (agy) 1.5.30+ с обобщёнными структурными масками, вариантами участков и без потолка MaxVersion."),
        new ReleaseNoteBlock(ReleaseNoteBlockKind.Bullet, "Исправлены самоотмена пост-скана и инвалидация кэша: статус, бейджи и кнопки обновляются сразу после применения, отката, выбора файла и смены копии."),
        new ReleaseNoteBlock(ReleaseNoteBlockKind.Bullet, "Приоритетное сканирование активной цели с фоновой проверкой остальных целей, быстрый путь для одинаковых копий и мемоизация поиска на файлах 230–300 МБ."),
        new ReleaseNoteBlock(ReleaseNoteBlockKind.Bullet, "Исправлена работа патчера при запуске от имени администратора для подписанного Google LLC agy.exe без запуска стороннего EXE."),
        new ReleaseNoteBlock(ReleaseNoteBlockKind.Bullet, "Расширен автопоиск на разных ПК (Squirrel app-*, App Paths, HKCU/HKLM Uninstall, WinGet, Chocolatey) и выбор файла или папки в «Обзор»."),
        new ReleaseNoteBlock(ReleaseNoteBlockKind.SubHeading, "Обновления и диалоги"),
        new ReleaseNoteBlock(ReleaseNoteBlockKind.Bullet, "Исправлен адрес проверки релизов GitHub (Antigravity-Gemini-DNS) с сохранением совместимости со slug AGDNS и безопасными редиректами."),
        new ReleaseNoteBlock(ReleaseNoteBlockKind.Bullet, "Устранено перекрытие текста и кнопок в диалогах подтверждения на 96–192 DPI (RU/EN), выровнены кнопки согласия (36/64), иконки, TabOrder и тексты вкладки «Патч»."),

        new ReleaseNoteBlock(ReleaseNoteBlockKind.Heading, "Версия 1.2.2 — 08.12.2026"),
        new ReleaseNoteBlock(ReleaseNoteBlockKind.SubHeading, "Интерфейс и UX"),
        new ReleaseNoteBlock(ReleaseNoteBlockKind.Bullet, "Единая тёмная дизайн-система, сдержанная шапка AGDNS 1.2.2 и переключатель анимаций в Настройках."),
        new ReleaseNoteBlock(ReleaseNoteBlockKind.Bullet, "Стабильная вёрстка «Моста», расширенная таблица «Замера» и наглядная сетка деталей патчера."),
        new ReleaseNoteBlock(ReleaseNoteBlockKind.Bullet, "Переработанная вкладка «Инфо» со свободной иерархией и отдельным экраном офлайн-истории изменений."),
        new ReleaseNoteBlock(ReleaseNoteBlockKind.SubHeading, "Обновления"),
        new ReleaseNoteBlock(ReleaseNoteBlockKind.Bullet, "Проверка релизов GitHub при запуске и каждые 12 часов с ETag (HTTP 304) и дедупликацией запросов."),
        new ReleaseNoteBlock(ReleaseNoteBlockKind.Bullet, "Проверка свободного места, SHA-256, заголовка PE x64 и версии перед атомарным обновлением с откатом."),
        new ReleaseNoteBlock(ReleaseNoteBlockKind.Bullet, "Безопасный офлайн-рендер Markdown/HTML в описаниях релизов без загрузки внешнего контента."),
        new ReleaseNoteBlock(ReleaseNoteBlockKind.SubHeading, "DNS-мост и диагностика"),
        new ReleaseNoteBlock(ReleaseNoteBlockKind.Bullet, "Обновлённый каталог DNS по итогам аудита безопасности: 7 основных профилей (Tier A + избранные Tier B), 10 резервных узлов и вывод исключённых/карантинных профилей."),
        new ReleaseNoteBlock(ReleaseNoteBlockKind.Bullet, "Свои DNS/DoH-профили в Настройках и CLI (custom-profiles.json) с проверкой L1–L4, импортом и экспортом."),
        new ReleaseNoteBlock(ReleaseNoteBlockKind.Bullet, "Послойная диагностика L1–L5: выявление антибота Google (/sorry) и HTTP 429 с понижением в рейтинге."),
        new ReleaseNoteBlock(ReleaseNoteBlockKind.Bullet, "Hosts-aware проверка ALT_HOSTS_ACTIVE, WAL-транзакции Zapret и строгий контроль ownership NRPT/hosts/Firewall."),
        new ReleaseNoteBlock(ReleaseNoteBlockKind.SubHeading, "Патчер"),
        new ReleaseNoteBlock(ReleaseNoteBlockKind.Bullet, "Поддержка CLI (agy) 1.5.25+ и синхронизация парных копий ~/.gemini/bin/agy.exe для Antigravity IDE."),
        new ReleaseNoteBlock(ReleaseNoteBlockKind.Bullet, "Потоковый расчёт SHA-256 (−42% пикового RAM) и точный статус цифровой подписи Authenticode."),
        new ReleaseNoteBlock(ReleaseNoteBlockKind.SubHeading, "Стабильность"),
        new ReleaseNoteBlock(ReleaseNoteBlockKind.Bullet, "User-scoped IPC v2 (DACL/MIC), fail-closed защита журналов и бэкапов, полный паритет RU/EN."),

        new ReleaseNoteBlock(ReleaseNoteBlockKind.Heading, "Версия 1.2.1 — 03.12.2026"),
        new ReleaseNoteBlock(ReleaseNoteBlockKind.SubHeading, "Движок и стабильность"),
        new ReleaseNoteBlock(ReleaseNoteBlockKind.Bullet, "Защита чтения/записи журналов CAS от блокировок антивируса и отслеживание загрузки ОС (BootId)."),
        new ReleaseNoteBlock(ReleaseNoteBlockKind.Bullet, "Исправлен откат сторонних правил NRPT, hosts и Windows Firewall; добавлена поддержка Zapret 2 (winws2.exe)."),
        new ReleaseNoteBlock(ReleaseNoteBlockKind.SubHeading, "Производительность и сборка"),
        new ReleaseNoteBlock(ReleaseNoteBlockKind.Bullet, "Размер Portable EXE снижен на 61,5% за счёт тримминга и селективного ReadyToRun при меньшем расходе RAM."),

        new ReleaseNoteBlock(ReleaseNoteBlockKind.Heading, "Версия 1.2.0 — 02.12.2026"),
        new ReleaseNoteBlock(ReleaseNoteBlockKind.SubHeading, "Основные возможности"),
        new ReleaseNoteBlock(ReleaseNoteBlockKind.Bullet, "Встроенный патчер клиентов (Antigravity, IDE, CLI), самообновление GitHub и устранение сетевых конфликтов."),
        new ReleaseNoteBlock(ReleaseNoteBlockKind.Bullet, "Поддержка частичного режима моста, запасного режима ALT_HOSTS_ACTIVE и повышенного автозапуска.")
      };
    }
  }
}
