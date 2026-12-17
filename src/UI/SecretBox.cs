using System;
using System.Media;
using System.Runtime.InteropServices;
using System.Windows.Forms;

namespace KeyBox.UI
{
    /// <summary>
    /// Однострочное поле для пароля, которое при вставке не теряет строк. Обычное однострочное поле
    /// Windows берёт из буфера только первую строку — ключ SSH или сертификат молча обрезался бы.
    /// Здесь текст из нескольких строк вставляется целиком, с переводами строк. Если же строка одна
    /// и за ней только перевод строки (так бывает, когда строку копируют целиком), вставляется
    /// она одна — как в обычном поле.
    /// </summary>
    internal sealed class SecretBox : TextBox
    {
        private const int WM_PASTE = 0x0302;

        protected override void WndProc(ref Message m)
        {
            if (m.Msg == WM_PASTE && !ReadOnly && PasteSeveralLines()) return;
            base.WndProc(ref m);
        }

        /// <summary>
        /// Каким станет текст поля после вставки: null — вставку сделает само поле (в тексте одна строка),
        /// а если вставка не помещается, возвращается прежний текст: лучше ничего не вставить,
        /// чем обрезать ключ.
        /// </summary>
        internal static string AfterPaste(string current, int start, int length, string pasted, int maxLength)
        {
            if (string.IsNullOrEmpty(pasted)) return null;
            if (pasted.TrimEnd('\r', '\n').IndexOfAny(new[] { '\r', '\n' }) < 0) return null;

            current = current ?? "";
            start = Math.Max(0, Math.Min(start, current.Length));
            length = Math.Max(0, Math.Min(length, current.Length - start));
            string result = current.Substring(0, start) + pasted + current.Substring(start + length);
            return maxLength > 0 && result.Length > maxLength ? current : result;
        }

        private bool PasteSeveralLines()
        {
            string pasted;
            try
            {
                if (!Clipboard.ContainsText()) return false;
                pasted = Clipboard.GetText();
            }
            catch (ExternalException)
            {
                return false;
            }

            int start = SelectionStart;
            string before = Text;
            string after = AfterPaste(before, start, SelectionLength, pasted, MaxLength);
            if (after == null) return false;
            if (after == before)
            {
                SystemSounds.Beep.Play();
                return true;
            }
            Text = after;
            SelectionStart = start + pasted.Length;
            SelectionLength = 0;
            return true;
        }
    }
}
