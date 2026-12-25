using System;
using System.Collections.Generic;
using System.Drawing;
using System.IO;
using System.Linq;
using System.Runtime.InteropServices;
using System.Threading;
using System.Threading.Tasks;
using System.Windows.Forms;

namespace AGDNS {
 // Compact modal dialog for managing Layer-3 user custom DoH profiles (CRUD, L1-L4 pre-apply test, import/export, reset).
 // Strictly follows Visual Design Freeze (AGDNS Sans, Theme palette, CompactDialog chrome, 96-192 DPI).
 internal sealed class CustomProfilesForm : CompactDialog {
  [DllImport("uxtheme.dll",CharSet=CharSet.Unicode)]static extern int SetWindowTheme(IntPtr hwnd,string app,string ids);
  readonly string storePath;
  readonly DarkListBox listBox = new DarkListBox();
  readonly DarkTextField txtName = new DarkTextField(), txtTemplate = new DarkTextField(), txtServers = new DarkTextField(), txtNote = new DarkTextField();
  readonly Label lblStatus = new Label();
  readonly Panel body = new Panel();
  readonly PillButton btnSave = new PillButton(), btnTest = new PillButton(), btnNew = new PillButton(), btnDelete = new PillButton();
  readonly PillButton btnImport = new PillButton(), btnExport = new PillButton(), btnReset = new PillButton(), btnClose = new PillButton();

  List<CustomProfileEntry> items = new List<CustomProfileEntry>();
  string editingId;
  bool busy;
  bool futureVersionBlocked;
  int verifySerial;
  CancellationTokenSource verifyCts;
  Label headerLabel;
  Panel listCard, editCard, footerPanel, spacer1, spacer2;
  TableLayoutPanel editGrid, rowTop, rowBot;
  public bool Changed { get; private set; }

  internal CustomProfilesForm(string storePath = null) {
   this.storePath = storePath;
   SuspendLayout();
   AutoScaleDimensions = new SizeF(96, 96);
   AutoScaleMode = AutoScaleMode.Dpi;
   Text = L.T("Свои DNS-профили");
   FormBorderStyle = FormBorderStyle.None;
   ShowInTaskbar = false;
   MaximizeBox = false;
   MinimizeBox = false;
   StartPosition = FormStartPosition.CenterParent;
   ClientSize = new Size(440, 600);
   BackColor = Theme.Bg;
   ForeColor = Theme.Text;
   Font = Theme.FontBody();

   headerLabel = new Label {
    Dock = DockStyle.Top,
    Height = 52,
    Padding = new Padding(14, 6, 14, 2),
    Font = Theme.FontSecondary(),
    ForeColor = Theme.Muted,
    BackColor = Theme.Bg,
    UseMnemonic = false,
    Text = L.T("Локальные DoH-профили хранятся отдельно от встроенного каталога. Допустимы только https:// с доменным именем и 0–4 публичных IPv4.")
   };
   Controls.Add(headerLabel);

   body.Dock = DockStyle.Fill;
   body.Padding = new Padding(14, 4, 14, 0);
   body.BackColor = Theme.Bg;
   body.AutoScroll = true;
   body.HandleCreated += (_, __) => { try { SetWindowTheme(body.Handle, "DarkMode_Explorer", null); } catch { } };

   // Saved profiles list (DarkListBox renders its own clean rounded surface)
   listCard = new Panel { Dock = DockStyle.Top, Height = 104, Padding = Padding.Empty, BackColor = Theme.Bg };
   listBox.Dock = DockStyle.Fill;
   listBox.ItemHeight = 24;
   listBox.Font = Theme.FontSupport();
   listBox.EmptyText = L.T("Нет сохранённых профилей");
   listBox.SelectedIndexChanged += (_, __) => OnSelectItem();
   listCard.Controls.Add(listBox);

   // Editor card
   editCard = new RoundPanel { Dock = DockStyle.Top, Height = 232, Padding = new Padding(10, 8, 10, 8), Fill = Theme.Card, Border = Theme.Divider, Radius = Theme.RadiusCtrl };
   editGrid = new TableLayoutPanel { Dock = DockStyle.Fill, ColumnCount = 1, RowCount = 9, BackColor = Theme.Card };
   var grid = editGrid;
   grid.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 100));
   void AddField(int rowLabel, string caption, DarkTextField field, string placeholder) {
    grid.RowStyles.Add(new RowStyle(SizeType.Absolute, 18));
    grid.RowStyles.Add(new RowStyle(SizeType.Absolute, 34));
    var l = new Label { Text = caption, ForeColor = Theme.Muted, Font = Theme.FontMeta(), Dock = DockStyle.Fill, TextAlign = ContentAlignment.BottomLeft, UseMnemonic = false };
    field.Dock = DockStyle.Fill;
    field.Box.Font = Theme.FontSupport();
    field.Placeholder = placeholder;
    field.Margin = new Padding(0, 2, 0, 2);
    grid.Controls.Add(l, 0, rowLabel);
    grid.Controls.Add(field, 0, rowLabel + 1);
   }
   AddField(0, L.T("Название (до 28 символов)"), txtName, "My DoH");
   AddField(2, L.T("DoH URL (обязательно https://домен/...)"), txtTemplate, "https://dns.example.com/dns-query");
   AddField(4, L.T("Публичные IPv4 (необязательно, до 4 через запятую)"), txtServers, "1.1.1.1, 1.0.0.1");
   AddField(6, L.T("Заметка (необязательно)"), txtNote, L.T("Личный или проверенный сервер"));
   grid.RowStyles.Add(new RowStyle(SizeType.Percent, 100));
   editCard.Controls.Add(grid);

   lblStatus.Dock = DockStyle.Top;
   lblStatus.AutoSize = true;
   lblStatus.MinimumSize = new Size(0, 36);
   lblStatus.Padding = new Padding(2, 6, 2, 6);
   lblStatus.Font = Theme.FontSecondary();
   lblStatus.ForeColor = Theme.Muted;
   lblStatus.BackColor = Theme.Bg;
   lblStatus.UseMnemonic = false;
   lblStatus.Text = L.T("Выберите профиль для правки или введите новый. Нажмите «Проверить» для теста L1–L4 без записи.");
   body.ClientSizeChanged += (_, __) => {
    int w = Math.Max(80, body.ClientSize.Width - body.Padding.Horizontal - 4);
    lblStatus.MaximumSize = new Size(w, 0);
   };

   spacer1 = new Panel { Dock = DockStyle.Top, Height = 8, BackColor = Theme.Bg };
   spacer2 = new Panel { Dock = DockStyle.Top, Height = 4, BackColor = Theme.Bg };
   body.Controls.Add(lblStatus);
   body.Controls.Add(spacer2);
   body.Controls.Add(editCard);
   body.Controls.Add(spacer1);
   body.Controls.Add(listCard);
   Controls.Add(body);

   // Action bars
   footerPanel = new Panel { Dock = DockStyle.Bottom, Height = 86, Padding = new Padding(12, 4, 12, 10), BackColor = Theme.Bg };
   var footer = footerPanel;
   rowTop = new TableLayoutPanel { Dock = DockStyle.Top, Height = 34, ColumnCount = 4, RowCount = 1, BackColor = Theme.Bg };
   for (int c = 0; c < 4; c++) rowTop.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 25));
   rowTop.RowStyles.Add(new RowStyle(SizeType.Percent, 100));
   void StyleBtn(PillButton b, string text, Color fill, Color fg, Action onClick) {
    b.Text = text;
    b.Font = Theme.FontSupport(true);
    b.ForeColor = fg;
    b.SetFill(fill);
    b.Dock = DockStyle.Fill;
    b.Margin = new Padding(3, 2, 3, 2);
    b.Click += (_, __) => onClick();
   }
   StyleBtn(btnNew, L.T("Новый"), Theme.Raised, Theme.Text, ClearEditor);
   StyleBtn(btnTest, L.T("Проверить"), Theme.Soft, Theme.Text, () => { _ = VerifyCurrentAsync(); });
   StyleBtn(btnSave, L.T("Сохранить"), Theme.Accent, Theme.ActionOn, SaveCurrent);
   StyleBtn(btnDelete, L.T("Удалить"), Theme.Danger, Theme.ActionOn, DeleteSelected);
   rowTop.Controls.Add(btnNew, 0, 0);
   rowTop.Controls.Add(btnTest, 1, 0);
   rowTop.Controls.Add(btnSave, 2, 0);
   rowTop.Controls.Add(btnDelete, 3, 0);

   rowBot = new TableLayoutPanel { Dock = DockStyle.Bottom, Height = 34, ColumnCount = 4, RowCount = 1, BackColor = Theme.Bg };
   for (int c = 0; c < 4; c++) rowBot.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 25));
   rowBot.RowStyles.Add(new RowStyle(SizeType.Percent, 100));
   StyleBtn(btnImport, L.T("Импорт"), Theme.Raised, Theme.Text, ImportFile);
   StyleBtn(btnExport, L.T("Экспорт"), Theme.Raised, Theme.Text, ExportFile);
   StyleBtn(btnReset, L.T("Сбросить"), Theme.Raised, Theme.Text, ResetAll);
   StyleBtn(btnClose, L.T("Закрыть"), Theme.Soft, Theme.Text, () => { DialogResult = Changed ? DialogResult.OK : DialogResult.Cancel; Close(); });
   rowBot.Controls.Add(btnImport, 0, 0);
   rowBot.Controls.Add(btnExport, 1, 0);
   rowBot.Controls.Add(btnReset, 2, 0);
   rowBot.Controls.Add(btnClose, 3, 0);

   footer.Controls.Add(rowBot);
   footer.Controls.Add(rowTop);
   Controls.Add(footer);

   BuildDialogChrome();
   headerLabel.BringToFront();
   footer.BringToFront();
   body.BringToFront();
   CaptureDialogFonts(this);
   LayoutContents();
   KeyPreview = true;
   ResumeLayout(true);
   ReloadList();
  }

  void LayoutContents() {
   float k = Theme.ScaleOf(this);
   int S(int v) => Math.Max(1, (int)Math.Round(v * k));
   ScaleDialogFonts(k);
   Size work = Screen.FromControl(this).WorkingArea.Size;
   int targetW = Math.Min(work.Width, S(440));
   int targetH = Math.Min(work.Height, S(600));
   if (ClientSize.Width != targetW || ClientSize.Height != targetH) ClientSize = new Size(targetW, targetH);
   if (headerLabel != null) {
    int padX = S(14), padTop = S(6), padBot = S(4);
    int wrapW = Math.Max(80, ClientSize.Width - 2 * padX);
    int th = TextRenderer.MeasureText(headerLabel.Text ?? "", headerLabel.Font, new Size(wrapW, int.MaxValue / 4), TextFormatFlags.WordBreak | TextFormatFlags.NoPrefix).Height;
    headerLabel.Height = Math.Max(S(46), th + padTop + padBot + S(4));
    headerLabel.Padding = new Padding(padX, padTop, padX, padBot);
   }
   if (listCard != null) listCard.Height = S(104);
   listBox.ItemHeight = S(24);
   if (editCard != null) { editCard.Height = S(232); editCard.Padding = new Padding(S(10), S(8), S(10), S(8)); }
   if (editGrid != null && editGrid.RowStyles.Count >= 8) {
    for (int r = 0; r < 8; r += 2) {
     editGrid.RowStyles[r].Height = S(18);
     editGrid.RowStyles[r + 1].Height = S(34);
    }
   }
   if (spacer1 != null) spacer1.Height = S(8);
   if (spacer2 != null) spacer2.Height = S(4);
   if (footerPanel != null) { footerPanel.Height = S(86); footerPanel.Padding = new Padding(S(12), S(4), S(12), S(10)); }
   if (rowTop != null) rowTop.Height = S(34);
   if (rowBot != null) rowBot.Height = S(34);
   body.Padding = new Padding(S(14), S(4), S(14), 0);
  }

  protected override void OnShown(EventArgs e) {
   base.OnShown(e);
   LayoutContents();
   FitToWorkArea();
  }

  protected override void OnDpiChanged(DpiChangedEventArgs e) {
   base.OnDpiChanged(e);
   LayoutContents();
   FitToWorkArea();
  }

  protected override bool ProcessCmdKey(ref Message msg, Keys keyData) {
   if (keyData == Keys.Escape) {
    if (busy) {
     verifyCts?.Cancel();
    } else {
     DialogResult = Changed ? DialogResult.OK : DialogResult.Cancel;
     Close();
    }
    return true;
   }
   return base.ProcessCmdKey(ref msg, keyData);
  }

  protected override void OnFormClosing(FormClosingEventArgs e) {
   verifyCts?.Cancel();
   verifyCts?.Dispose();
   verifyCts = null;
   base.OnFormClosing(e);
  }

  void SetStatus(string text, Color color) {
   lblStatus.Text = text ?? "";
   lblStatus.ForeColor = color;
  }

  void UpdateButtons() {
   bool hasSel = listBox.SelectedIndex >= 0 && listBox.SelectedIndex < items.Count;
   bool canEdit = !busy && !futureVersionBlocked;
   listBox.Enabled = !busy;
   txtName.Enabled = canEdit;
   txtTemplate.Enabled = canEdit;
   txtServers.Enabled = canEdit;
   txtNote.Enabled = canEdit;
   btnNew.Enabled = canEdit;
   btnTest.Enabled = canEdit;
   btnSave.Enabled = canEdit;
   btnDelete.Enabled = canEdit && hasSel;
   btnImport.Enabled = canEdit;
   btnExport.Enabled = !busy && items.Count > 0;
   btnReset.Enabled = canEdit && items.Count > 0;
   btnClose.Enabled = !busy;
  }

  void ReloadList(string selectId = null) {
   items = CustomProfileStore.Load(storePath);
   string note = CustomProfileStore.LastLoadNote;
   futureVersionBlocked = string.Equals(note, "FUTURE_VERSION", StringComparison.OrdinalIgnoreCase);
   var lines = new List<string>(items.Count);
   foreach (var item in items) {
    string pins = item.Servers != null && item.Servers.Length > 0 ? " [" + string.Join(", ", item.Servers) + "]" : " [" + L.T("авто-IP") + "]";
    lines.Add(item.Name + "  ·  " + item.Template + pins);
   }
   listBox.SetItems(lines);
   if (!string.IsNullOrEmpty(selectId)) {
    int idx = items.FindIndex(x => string.Equals(x.Id, selectId, StringComparison.OrdinalIgnoreCase));
    if (idx >= 0) listBox.SelectedIndex = idx;
   } else if (items.Count == 0) {
    ClearEditor();
   }
   if (futureVersionBlocked) {
    SetStatus(L.T("Файл профилей создан более новой версией программы."), Theme.Red);
   } else if (!string.IsNullOrEmpty(note) && note != "OK") {
    SetStatus((L.En ? "Profiles store notice: " : "Предупреждение файла профилей: ") + note, Theme.Amber);
   }
   UpdateButtons();
  }

  void OnSelectItem() {
   int idx = listBox.SelectedIndex;
   if (idx < 0 || idx >= items.Count) { UpdateButtons(); return; }
   var e = items[idx];
   editingId = e.Id;
   txtName.Text = e.Name;
   txtTemplate.Text = e.Template;
   txtServers.Text = string.Join(", ", e.Servers ?? Array.Empty<string>());
   txtNote.Text = e.Note ?? "";
   SetStatus(L.T("Выбран профиль: ") + e.Id, Theme.Muted);
   UpdateButtons();
  }

  void ClearEditor() {
   editingId = null;
   listBox.SelectedIndex = -1;
   txtName.Text = "";
   txtTemplate.Text = "";
   txtServers.Text = "";
   txtNote.Text = "";
   SetStatus(L.T("Режим добавления нового профиля."), Theme.Muted);
   UpdateButtons();
  }

  void SaveCurrent() {
   if (busy) return;
   var res = CustomProfileStore.Upsert(editingId, txtName.Text, txtServers.Text, txtTemplate.Text, txtNote.Text, storePath);
   if (!res.Ok) {
    SetStatus(res.Message, Theme.Red);
    return;
   }
   Changed = true;
   editingId = res.Entry?.Id;
   ReloadList(editingId);
   SetStatus(L.T("Профиль сохранён: ") + (res.Entry?.Name ?? ""), Theme.Green);
  }

  void DeleteSelected() {
   if (busy || listBox.SelectedIndex < 0 || listBox.SelectedIndex >= items.Count) return;
   var item = items[listBox.SelectedIndex];
   var res = CustomProfileStore.Remove(item.Id, storePath);
   if (!res.Ok) { SetStatus(res.Message, Theme.Red); return; }
   Changed = true;
   ClearEditor();
   ReloadList();
   SetStatus(L.T("Профиль удалён: ") + item.Name, Theme.Amber);
  }

  async Task VerifyCurrentAsync() {
   if (busy) return;
   if (!CustomProfileStore.TryValidateEntry(editingId, txtName.Text, txtServers.Text, txtTemplate.Text, txtNote.Text, items, out var normalized, out string err)) {
    SetStatus(err, Theme.Red);
    return;
   }
   busy = true;
   int mySerial = ++verifySerial;
   UpdateButtons();
   SetStatus(L.T("Проверка DoH + TLS + HTTP (L1–L4)…"), Theme.Accent);
   verifyCts?.Cancel();
   verifyCts?.Dispose();
   verifyCts = new CancellationTokenSource(TimeSpan.FromSeconds(20));
   var token = verifyCts.Token;
   try {
    var result = await Task.Run(() => CustomProfileStore.VerifyProfileAsync(normalized.Template, normalized.Servers, token));
    if (IsDisposed || mySerial != verifySerial) return;
    if (result.Ok && (normalized.Servers == null || normalized.Servers.Length == 0) && result.ValidatedServers.Length > 0 && string.IsNullOrWhiteSpace(txtServers.Text)) {
     txtServers.Text = string.Join(", ", result.ValidatedServers.Take(4));
    }
    Color tone = !result.Ok ? Theme.Red : (result.AntiBotDetected || result.RateLimited || result.HttpWarning) ? Theme.Amber : Theme.Green;
    SetStatus(result.LayerSummary + " — " + result.Detail, tone);
   } catch (OperationCanceledException) {
    if (!IsDisposed && mySerial == verifySerial) SetStatus(L.T("Проверка отменена или превышен таймаут."), Theme.Amber);
   } catch (Exception ex) {
    if (!IsDisposed && mySerial == verifySerial) SetStatus(ex.Message, Theme.Red);
   } finally {
    if (mySerial == verifySerial) {
     busy = false;
     if (!IsDisposed) UpdateButtons();
    }
   }
  }

  void ExportFile() {
   if (busy || items.Count == 0) return;
   using var dlg = new SaveFileDialog {
    Title = L.T("Экспорт своих DNS-профилей"),
    Filter = "JSON (*.json)|*.json",
    FileName = "agdns-custom-profiles.json",
    RestoreDirectory = true
   };
   if (dlg.ShowDialog(this) != DialogResult.OK) return;
   try {
    string full = Path.GetFullPath(dlg.FileName);
    PatcherNativeIo.VerifyNoReparseInPath(full, allowMissingTail: true);
    byte[] data = new System.Text.UTF8Encoding(false).GetBytes(CustomProfileStore.ExportJson(storePath));
    string tmp = full + "." + Guid.NewGuid().ToString("N") + ".tmp";
    try {
     using (var fs = new FileStream(tmp, FileMode.CreateNew, FileAccess.Write, FileShare.None, 4096, FileOptions.WriteThrough)) {
      fs.Write(data, 0, data.Length);
      fs.Flush(true);
     }
     if (File.Exists(full)) File.Replace(tmp, full, null, ignoreMetadataErrors: true);
     else File.Move(tmp, full);
    } finally { try { if (File.Exists(tmp)) File.Delete(tmp); } catch { } }
    SetStatus(L.T("Профили экспортированы."), Theme.Green);
   } catch (Exception ex) {
    SetStatus(ex.Message, Theme.Red);
   }
  }

  void ImportFile() {
   if (busy) return;
   using var dlg = new OpenFileDialog {
    Title = L.T("Импорт своих DNS-профилей"),
    Filter = "JSON (*.json)|*.json",
    CheckFileExists = true,
    RestoreDirectory = true
   };
   if (dlg.ShowDialog(this) != DialogResult.OK) return;
   try {
    string full = Path.GetFullPath(dlg.FileName);
    PatcherNativeIo.VerifyNoReparseInPath(full);
    string text;
    using (var fs = new FileStream(full, FileMode.Open, FileAccess.Read, FileShare.Read)) {
     if (fs.Length > CustomProfileStore.MaxFileBytes) {
      SetStatus(L.T("Файл профилей превышает допустимый размер (256 КиБ)."), Theme.Red);
      return;
     }
     using (var sr = new StreamReader(fs, new System.Text.UTF8Encoding(false, true))) text = sr.ReadToEnd();
    }
    var res = CustomProfileStore.ImportJson(text, replace: false, path: storePath);
    if (!res.Ok) { SetStatus(res.Message, Theme.Red); return; }
    Changed = true;
    ReloadList();
    SetStatus(res.Message, Theme.Green);
   } catch (Exception ex) {
    SetStatus(ex.Message, Theme.Red);
   }
  }

  void ResetAll() {
   if (busy || items.Count == 0) return;
   if (!CompactDialog.Confirm(this, Text, L.T("Удалить все свои DNS-профили и оставить только стандартный каталог?"), L.En ? "Delete" : "Удалить", L.En ? "Cancel" : "Отмена", danger: true, defaultNo: true)) return;
   var res = CustomProfileStore.ResetAll(storePath);
   if (!res.Ok) { SetStatus(res.Message, Theme.Red); return; }
   Changed = true;
   ClearEditor();
   ReloadList();
   SetStatus(res.Message, Theme.Amber);
  }
 }
}
