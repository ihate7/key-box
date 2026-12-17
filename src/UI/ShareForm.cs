using System;
using System.Collections.Generic;
using System.Drawing;
using System.IO;
using System.Text;
using System.Windows.Forms;
using KeyBox.Crypto;
using KeyBox.Vault;

namespace KeyBox.UI
{
    /// <summary>
    /// «Передать записи»: выбранные записи сохраняются в отдельный маленький файл хранилища под своим
    /// паролем. На другом компьютере его открывают в KeyBox (перетащив файл на KeyBox.exe) или вливают
    /// в своё хранилище командой «Объединить с файлом…». Файл и пароль передаются разными путями.
    /// </summary>
    internal sealed class ShareForm : DialogForm
    {
        private readonly VaultData data;
        private readonly List<string> ids;
        private readonly string vaultPath;
        private readonly int clipboardSeconds;
        private readonly Label lblIntro;
        private readonly TextBox txtFilePassword;
        private readonly Button btnCopy;
        private readonly Button btnNew;
        private readonly CheckBox chkHistory;
        private readonly Button btnSave;
        private readonly Button btnCancel;

        /// <param name="data">Хранилище, из которого берутся записи.</param>
        /// <param name="ids">Какие записи передать.</param>
        /// <param name="what">Что передаётся — первая строка окна.</param>
        /// <param name="vaultPath">Файл открытого хранилища: поверх него и рядом с ним сохранять нельзя.</param>
        /// <param name="clipboardSeconds">Через сколько секунд стереть скопированный пароль из буфера обмена.</param>
        public ShareForm(VaultData data, List<string> ids, string what, string vaultPath, int clipboardSeconds)
            : base(L.T("Передать записи", "Send entries"), 520)
        {
            Name = "ShareForm";
            this.data = data;
            this.ids = ids;
            this.vaultPath = vaultPath;
            this.clipboardSeconds = clipboardSeconds;

            Body.ColumnCount = 1;
            Body.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 100f));

            lblIntro = Ui.MakeWrapLabel(what + "\n\n" + L.T("Они сохранятся в отдельный файл, зашифрованный этим паролем:",
                                                             "They are saved to a separate file encrypted with this password:"),
                ContentWidth, Ui.TextColor);
            lblIntro.Name = "lblIntro";
            Body.Controls.Add(lblIntro);

            var row = new TableLayoutPanel();
            row.AutoSize = true;
            row.AutoSizeMode = AutoSizeMode.GrowAndShrink;
            row.ColumnCount = 3;
            row.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 100f));
            row.ColumnStyles.Add(new ColumnStyle(SizeType.AutoSize));
            row.ColumnStyles.Add(new ColumnStyle(SizeType.AutoSize));
            row.Anchor = AnchorStyles.Left | AnchorStyles.Right;
            row.Margin = new Padding(0, Ui.S(8), 0, 0);

            txtFilePassword = new TextBox();
            txtFilePassword.Name = "txtFilePassword";
            txtFilePassword.ReadOnly = true;
            txtFilePassword.BackColor = SystemColors.Window;
            txtFilePassword.Font = Ui.MonoFont;
            txtFilePassword.Text = NewPassword();
            txtFilePassword.Anchor = AnchorStyles.Left | AnchorStyles.Right;
            txtFilePassword.Margin = Padding.Empty;

            btnCopy = Ui.MakeButton(L.T("Копировать", "Copy"));
            btnCopy.Name = "btnCopy";
            btnCopy.Margin = new Padding(Ui.S(6), 0, 0, 0);
            btnCopy.Click += delegate { CopyPassword(); };

            btnNew = Ui.MakeButton(L.T("Другой", "Another"));
            btnNew.Name = "btnNew";
            btnNew.Margin = new Padding(Ui.S(6), 0, 0, 0);
            btnNew.Click += delegate
            {
                txtFilePassword.Text = NewPassword();
                btnCopy.Text = L.T("Копировать", "Copy");
            };

            row.Controls.Add(txtFilePassword, 0, 0);
            row.Controls.Add(btnCopy, 1, 0);
            row.Controls.Add(btnNew, 2, 0);
            Body.Controls.Add(row);

            chkHistory = new CheckBox();
            chkHistory.Name = "chkHistory";
            chkHistory.Text = L.T("Вместе с прежними паролями записей", "Together with the previous passwords of the entries");
            chkHistory.AutoSize = true;
            chkHistory.Font = Ui.Font;
            chkHistory.Margin = new Padding(0, Ui.S(10), 0, 0);
            Body.Controls.Add(chkHistory);

            Label hint = Ui.MakeWrapLabel(L.T(
                "Файл и пароль отправляйте разными путями: файл — в мессенджере или почтой, пароль — голосом или в другом мессенджере. " +
                "На другом компьютере перетащите файл на KeyBox.exe и введите пароль. Или влейте его в своё хранилище: «⋯» → «Объединить с файлом…».",
                "Send the file and the password by different routes: the file by messenger or mail, the password by voice or another messenger. " +
                "On the other computer, drag the file onto KeyBox.exe and enter the password. Or merge it into your own vault: “⋯” → “Merge with a file…”."),
                ContentWidth, Ui.Muted);
            hint.Name = "lblHint";
            hint.Margin = new Padding(0, Ui.S(14), 0, 0);
            Body.Controls.Add(hint);

            btnSave = Ui.MakeButton(L.T("Сохранить файл…", "Save the file…"));
            btnSave.Name = "btnSave";
            btnSave.Click += delegate { SaveOrClose(); };
            btnCancel = Ui.MakeButton(L.T("Отмена", "Cancel"));
            btnCancel.Name = "btnCancel";
            btnCancel.DialogResult = DialogResult.Cancel;
            SetButtons(btnSave, btnCancel, false);
        }

        /// <summary>Куда сохранён файл; null — не сохранён.</summary>
        public string SavedPath { get; private set; }

        /// <summary>Сколько записей в сохранённом файле.</summary>
        public int SavedCount { get; private set; }

        /// <summary>Пароль файла (тестам и вызывающему).</summary>
        public string FilePassword
        {
            get { return txtFilePassword.Text; }
        }

        /// <summary>
        /// Пароль файла: 16 знаков без похожих друг на друга (нет 0 и o, 1 и l) четырьмя группами —
        /// его легко продиктовать. 32 возможных знака, то есть 80 случайных бит; подбор ещё и
        /// замедляет Argon2id.
        /// </summary>
        internal static string NewPassword()
        {
            const string alphabet = "abcdefghijkmnpqrstuvwxyz23456789"; // 32 знака: байт делится без перекоса
            byte[] random = Cng.RandomBytes(16);
            var text = new StringBuilder(19);
            for (int i = 0; i < random.Length; i++)
            {
                if (i > 0 && i % 4 == 0) text.Append('-');
                text.Append(alphabet[random[i] % alphabet.Length]);
            }
            Array.Clear(random, 0, random.Length);
            return text.ToString();
        }

        private void CopyPassword()
        {
            btnCopy.Text = ClipboardGuard.Copy(txtFilePassword.Text, L.T("Пароль файла", "File password"), clipboardSeconds)
                ? L.T("Скопировано", "Copied")
                : L.T("Буфер занят", "Clipboard busy");
        }

        private void SaveOrClose()
        {
            if (SavedPath != null)
            {
                DialogResult = DialogResult.OK;
                return;
            }

            string title = L.T("Передать записи", "Send entries");
            string path = Ui.PickFile(this, true, title, L.T("Хранилища KeyBox (*.vault)|*.vault", "KeyBox vaults (*.vault)|*.vault"),
                "keybox-transfer-" + DateTime.Now.ToString("yyyy-MM-dd") + ".vault");
            if (path == null) return;

            // Поверх открытого хранилища, его резервной копии или временного файла — никогда.
            if (IsVaultFile(path))
            {
                MsgBox.Error(this, title, L.T("Это файл вашего хранилища. Выберите для передачи другое имя.",
                                              "This is a file of your vault. Choose another name for the transfer."));
                return;
            }

            VaultData copy = data.ExtractEntries(ids, chkHistory.Checked);
            try
            {
                // Перезапись подтверждена в окне выбора файла; прежний файл с этим именем уходит целиком.
                if (File.Exists(path)) File.Delete(path);
                VaultSession.WriteNew(path, txtFilePassword.Text, copy);
            }
            catch (VaultException ex) { Failed(title, ex); return; }
            catch (IOException ex) { Failed(title, ex); return; }
            catch (UnauthorizedAccessException ex) { Failed(title, ex); return; }
            catch (System.Security.SecurityException ex) { Failed(title, ex); return; }
            catch (NotSupportedException ex) { Failed(title, ex); return; }

            SavedPath = path;
            SavedCount = copy.Entries.Count;
            lblIntro.Text = L.F("Готово: «{0}», записей: {1}. Пароль к файлу:", "Done: “{0}”, entries: {1}. The password of the file:",
                Path.GetFileName(path), SavedCount);
            btnNew.Enabled = false;
            chkHistory.Enabled = false;
            btnSave.Text = L.T("Готово", "Done");
            btnCancel.Visible = false;
        }

        /// <summary>
        /// true, если это файл открытого хранилища: он сам, его резервная или временная копия — либо
        /// любая копия этого хранилища, в том числе тот же файл под другим путём (подключённый диск,
        /// короткое имя, ссылка). Копии узнаются по соли в заголовке: она у хранилища своя, а файл
        /// для передачи всякий раз получает новую.
        /// </summary>
        private bool IsVaultFile(string path)
        {
            if (string.IsNullOrEmpty(vaultPath)) return false;
            try
            {
                string full = Path.GetFullPath(path);
                foreach (string own in new[] { vaultPath, VaultSession.BackupPath(vaultPath), vaultPath + ".tmp" })
                {
                    if (string.Equals(full, Path.GetFullPath(own), StringComparison.OrdinalIgnoreCase)) return true;
                }
            }
            catch (ArgumentException) { return true; }
            catch (NotSupportedException) { return true; }
            catch (PathTooLongException) { return true; }

            VaultHeader theirs = VaultSession.Peek(path);
            VaultHeader ours = VaultSession.Peek(vaultPath);
            return theirs != null && ours != null && SameBytes(theirs.Salt, ours.Salt);
        }

        private static bool SameBytes(byte[] a, byte[] b)
        {
            if (a == null || b == null || a.Length != b.Length) return false;
            int difference = 0;
            for (int i = 0; i < a.Length; i++) difference |= a[i] ^ b[i];
            return difference == 0;
        }

        private void Failed(string title, Exception ex)
        {
            MsgBox.Error(this, title, L.T("Не удалось сохранить файл.\n\n", "Could not save the file.\n\n") + ex.Message);
        }
    }
}
