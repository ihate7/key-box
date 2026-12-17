using System;
using System.Collections.Generic;
using System.Windows.Forms;
using KeyBox.Vault;

namespace KeyBox.UI
{
    /// <summary>
    /// Создание и изменение группы: название и место в дереве — на верхнем уровне
    /// или внутри другой группы. Само хранилище окно не меняет, а только возвращает
    /// введённые значения.
    /// </summary>
    internal sealed class GroupForm : DialogForm
    {
        private sealed class ParentChoice
        {
            public string Id;
            public string Text;

            public override string ToString()
            {
                return Text;
            }
        }

        private readonly VaultData data;
        private readonly Group group;
        private readonly TextBox txtName;
        private readonly ComboBox cmbParent;
        private readonly Label lblError;

        /// <param name="data">Хранилище — из него берётся дерево групп.</param>
        /// <param name="group">Изменяемая группа или null для новой.</param>
        /// <param name="parentId">Где группа находится изначально (null — верхний уровень).</param>
        public GroupForm(VaultData data, Group group, string parentId)
            : base(group == null ? L.T("Новая группа", "New group") : L.T("Изменение группы", "Edit group"), 440)
        {
            this.data = data;
            this.group = group;
            Name = "GroupForm";

            Body.ColumnCount = 1;
            Body.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 100f));

            Body.Controls.Add(Ui.MakeLabel(L.T("Название", "Name")));

            txtName = new TextBox();
            txtName.Name = "txtName";
            txtName.Text = group == null ? "" : group.Name;
            txtName.MaxLength = VaultData.MaxGroupNameLength;
            txtName.Anchor = AnchorStyles.Left | AnchorStyles.Right;
            txtName.Margin = new Padding(0, Ui.S(6), 0, 0);
            txtName.TextChanged += delegate { Ui.ShowError(lblError, null); };
            Body.Controls.Add(txtName);

            Label parentLabel = Ui.MakeLabel(L.T("Находится в", "Located in"));
            parentLabel.Margin = new Padding(0, Ui.S(14), 0, 0);
            Body.Controls.Add(parentLabel);

            // Высота списка задаётся сразу: настоящую он получает только при создании окна,
            // и без этого при крупном масштабе экрана раскладка диалога съезжает.
            cmbParent = new ComboBox();
            cmbParent.Name = "cmbParent";
            cmbParent.DropDownStyle = ComboBoxStyle.DropDownList;
            cmbParent.Font = Ui.Font;
            cmbParent.Height = cmbParent.PreferredHeight;
            cmbParent.MaxDropDownItems = 16;
            cmbParent.Anchor = AnchorStyles.Left | AnchorStyles.Right;
            cmbParent.Margin = new Padding(0, Ui.S(6), 0, 0);
            FillParents(parentId);
            cmbParent.SelectedIndexChanged += delegate { Ui.ShowError(lblError, null); };
            Body.Controls.Add(cmbParent);

            lblError = Ui.MakeErrorLabel(ContentWidth);
            lblError.Margin = new Padding(0, Ui.S(10), 0, 0);
            Body.Controls.Add(lblError);

            Button ok = Ui.MakeButton(group == null ? L.T("Создать", "Create") : L.T("Сохранить", "Save"));
            ok.Name = "btnOk";
            ok.Click += OnOk;
            Button cancel = Ui.MakeButton(L.T("Отмена", "Cancel"));
            cancel.Name = "btnCancel";
            cancel.DialogResult = DialogResult.Cancel;
            SetButtons(ok, cancel, false);

            ActiveControl = txtName;
            txtName.SelectAll();
        }

        /// <summary>Введённое название без пробелов по краям.</summary>
        public string GroupName
        {
            get { return txtName.Text.Trim(); }
        }

        /// <summary>
        /// Группа с тем же названием в выбранном месте, с которой пользователь решил объединить
        /// изменяемую; null — обычное переименование или перенос.
        /// </summary>
        public Group MergeTarget { get; private set; }

        /// <summary>Выбранная родительская группа; null — верхний уровень.</summary>
        public string ParentId
        {
            get
            {
                var choice = cmbParent.SelectedItem as ParentChoice;
                return choice == null ? null : choice.Id;
            }
        }

        private void FillParents(string selectedId)
        {
            // Группу нельзя вложить в саму себя и в собственные подгруппы — их в списке нет.
            var excluded = new HashSet<string>();
            if (group != null)
            {
                excluded.Add(group.Id);
                foreach (Group descendant in data.DescendantsOf(group.Id)) excluded.Add(descendant.Id);
            }

            var top = new ParentChoice();
            top.Id = null;
            top.Text = L.T("Верхний уровень", "Top level");
            cmbParent.Items.Add(top);
            cmbParent.SelectedIndex = 0;

            foreach (Group candidate in data.TreeOrder(Ui.CompareNatural))
            {
                if (excluded.Contains(candidate.Id)) continue;

                var choice = new ParentChoice();
                choice.Id = candidate.Id;
                choice.Text = data.GroupPath(candidate.Id);
                cmbParent.Items.Add(choice);
                if (candidate.Id == selectedId)
                {
                    cmbParent.SelectedIndex = cmbParent.Items.Count - 1;
                }
            }
        }

        private void OnOk(object sender, EventArgs e)
        {
            string id = group == null ? null : group.Id;
            string problem = data.ValidateGroupParent(id, ParentId);
            if (problem != null)
            {
                Ui.ShowError(lblError, problem);
                cmbParent.Focus();
                return;
            }

            // Такая группа уже есть в выбранном месте: существующую можно объединить с ней.
            Group twin = group == null ? null : data.FindSiblingByName(txtName.Text, ParentId, id);
            if (twin != null)
            {
                if (!ConfirmMerge(this, group, twin)) return;
                MergeTarget = twin;
                DialogResult = DialogResult.OK;
                return;
            }

            problem = data.ValidateGroupName(txtName.Text, ParentId, id);
            if (problem != null)
            {
                Ui.ShowError(lblError, problem);
                txtName.Focus();
                txtName.SelectAll();
                return;
            }
            DialogResult = DialogResult.OK;
        }

        /// <summary>Спрашивает, объединить ли группу с одноимённой, которая уже есть в выбранном месте.</summary>
        public static bool ConfirmMerge(IWin32Window owner, Group group, Group twin)
        {
            return MsgBox.Confirm(owner, L.T("Объединение групп", "Merge groups"),
                L.F("Здесь уже есть группа «{0}».\n\nОбъединить с ней? Всё, что лежит в группе «{1}», — записи и подгруппы — переедет в «{0}», " +
                    "а сама группа «{1}» исчезнет. Подгруппы с одинаковыми названиями тоже объединятся.",
                    "There already is a group “{0}” here.\n\nMerge with it? Everything in the group “{1}” — entries and subgroups — moves to “{0}”, " +
                    "and the group “{1}” itself disappears. Subgroups with the same names are merged as well.",
                    Ui.Shorten(twin.Name, 60), Ui.Shorten(group.Name, 60)),
                L.T("Объединить", "Merge"), L.T("Отмена", "Cancel"));
        }
    }
}
