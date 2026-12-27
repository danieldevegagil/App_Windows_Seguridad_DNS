using System;
using System.Drawing;
using System.Windows.Forms;
using DnsSecurityCore;

namespace DnsSecurityApp
{
    public partial class SummaryForm : Form
    {
        private DatabaseManager _db;
        private ListView listViewSummary;
        private Button btnRefresh;
        private StatusStrip statusStrip1;
        private ToolStripStatusLabel lblTotal;
        private ToolStripStatusLabel lblSafe;
        private ToolStripStatusLabel lblLow;
        private ToolStripStatusLabel lblMedium;
        private ToolStripStatusLabel lblHigh;
        private ToolStripStatusLabel lblUnknown;

        private Button btnBlockDomain;
        private Button btnUnblockDomain;
        private string _selectedDomainForBlock = "";

        public SummaryForm(DatabaseManager db)
        {
            _db = db;
            SetupUI();
            listViewSummary.MouseClick += listViewSummary_MouseClick;
            LoadData();
        }

        private void SetupUI()
        {
            this.Text = "Resumen de Consultas DNS de Hoy";
            this.Size = new Size(820, 540);
            this.StartPosition = FormStartPosition.CenterParent;
            this.FormBorderStyle = FormBorderStyle.Sizable;

            listViewSummary = new ListView
            {
                Location = new Point(10, 10),
                Size = new Size(780, 420),
                View = View.Details,
                FullRowSelect = true,
                GridLines = true,
                HideSelection = false,
                Anchor = AnchorStyles.Top | AnchorStyles.Bottom | AnchorStyles.Left | AnchorStyles.Right
            };

            listViewSummary.Columns.Add("Dominio", 240, HorizontalAlignment.Left);
            listViewSummary.Columns.Add("Aplicación", 150, HorizontalAlignment.Left);
            listViewSummary.Columns.Add("Nº Veces", 70, HorizontalAlignment.Center);
            listViewSummary.Columns.Add("Última", 90, HorizontalAlignment.Center);
            listViewSummary.Columns.Add("Riesgo IA", 90, HorizontalAlignment.Left);
            listViewSummary.Columns.Add("Categoría", 130, HorizontalAlignment.Left);
            listViewSummary.Columns.Add("Bloqueado", 70, HorizontalAlignment.Center);

            statusStrip1 = new StatusStrip();
            lblTotal = new ToolStripStatusLabel { Text = "Total: 0" };
            lblSafe = new ToolStripStatusLabel { Text = "Seguro: 0" };
            lblLow = new ToolStripStatusLabel { Text = "Bajo: 0" };
            lblMedium = new ToolStripStatusLabel { Text = "Medio: 0" };
            lblHigh = new ToolStripStatusLabel { Text = "Alto: 0" };
            lblUnknown = new ToolStripStatusLabel { Text = "Desconocido: 0" };
            statusStrip1.Items.AddRange(new ToolStripItem[] { lblTotal, lblSafe, lblLow, lblMedium, lblHigh, lblUnknown });

            btnRefresh = new Button { Text = "Actualizar", Location = new Point(700, 440), Width = 90, Height = 30 };
            btnRefresh.Click += (s, e) => LoadData();

            btnBlockDomain = new Button
            {
                Text = "Bloquear",
                Location = new Point(10, 440),
                Width = 110,
                Height = 30,
                BackColor = Color.DarkRed,
                ForeColor = Color.White,
                Enabled = false
            };
            btnBlockDomain.Click += BtnBlockDomain_Click;

            btnUnblockDomain = new Button
            {
                Text = "Desbloquear",
                Location = new Point(130, 440),
                Width = 110,
                Height = 30,
                BackColor = Color.DarkGreen,
                ForeColor = Color.White,
                Enabled = false
            };
            btnUnblockDomain.Click += BtnUnblockDomain_Click;

            this.Controls.Add(listViewSummary);
            this.Controls.Add(statusStrip1);
            this.Controls.Add(btnRefresh);
            this.Controls.Add(btnBlockDomain);
            this.Controls.Add(btnUnblockDomain);
        }

        private void LoadData()
        {
            listViewSummary.Items.Clear();
            int total = 0, safe = 0, low = 0, medium = 0, high = 0, unknown = 0;

            var items = _db.GetTodayQueriesSummary();
            foreach (var item in items)
            {
                total++;
                var lvi = new ListViewItem(item.Domain);
                lvi.SubItems.Add(item.ProcessName);
                lvi.SubItems.Add(item.Count.ToString());

                string timeStr = item.LastTimestamp;
                if (DateTime.TryParse(item.LastTimestamp, out var dt))
                {
                    timeStr = dt.ToLocalTime().ToString("HH:mm:ss");
                }
                lvi.SubItems.Add(timeStr);
                lvi.SubItems.Add(item.RiskLevel);
                lvi.SubItems.Add(item.Category);

                string fwStatus = item.IsFirewallBlocked == 1 ? "Sí" : "No";
                lvi.SubItems.Add(fwStatus);

                Color rowColor = Color.White;
                switch (item.RiskLevel?.Trim().ToLower())
                {
                    case "safe": rowColor = Color.FromArgb(200, 255, 200); safe++; break;
                    case "low": rowColor = Color.FromArgb(255, 255, 200); low++; break;
                    case "medium": rowColor = Color.FromArgb(255, 230, 200); medium++; break;
                    case "high": rowColor = Color.FromArgb(255, 200, 200); high++; break;
                    default: rowColor = Color.FromArgb(230, 230, 230); unknown++; break;
                }
                lvi.BackColor = rowColor;
                listViewSummary.Items.Add(lvi);
            }

            lblTotal.Text = $"Total: {total}";
            lblSafe.Text = $"Seguro: {safe}";
            lblLow.Text = $"Bajo: {low}";
            lblMedium.Text = $"Medio: {medium}";
            lblHigh.Text = $"Alto: {high}";
            lblUnknown.Text = $"Desconocido: {unknown}";
        }

        private void listViewSummary_MouseClick(object sender, MouseEventArgs e)
        {
            var hit = listViewSummary.HitTest(e.Location);
            if (hit.Item != null && hit.Item.Index >= 0)
            {
                string domain = hit.Item.Text;
                _selectedDomainForBlock = domain;

                var items = _db.GetTodayQueriesSummary();
                bool isBlocked = false;
                foreach (var i in items)
                {
                    if (i.Domain.Equals(domain, StringComparison.OrdinalIgnoreCase) && i.IsFirewallBlocked == 1)
                    {
                        isBlocked = true;
                        break;
                    }
                }

                btnBlockDomain.Enabled = !isBlocked;
                btnUnblockDomain.Enabled = isBlocked;
            }
        }

        private void BtnBlockDomain_Click(object? sender, EventArgs e)
        {
            if (string.IsNullOrEmpty(_selectedDomainForBlock)) return;
            string safeDomain = _selectedDomainForBlock.Replace(".", "_");
            string ruleName = $"DNS_App_Bloqueo_{safeDomain}";

            bool ok = FirewallManager.BlockDomainOrIp(_selectedDomainForBlock, ruleName);
            if (ok)
            {
                _db.UpdateFirewallStatus(_selectedDomainForBlock, ruleName, 1);
                LoadData();
                MessageBox.Show($"Regla creada: {ruleName}\n\nPara desbloquear, seleccione la entrada y pulse 'Desbloquear'.", "Bloqueado", MessageBoxButtons.OK, MessageBoxIcon.Information);
            }
            else
            {
                MessageBox.Show("Error al crear regla de firewall.", "Error", MessageBoxButtons.OK, MessageBoxIcon.Error);
            }
        }

        private void BtnUnblockDomain_Click(object? sender, EventArgs e)
        {
            if (string.IsNullOrEmpty(_selectedDomainForBlock)) return;
            string ruleName = "";
            var items = _db.GetTodayQueriesSummary();
            foreach (var i in items)
            {
                if (i.Domain.Equals(_selectedDomainForBlock, StringComparison.OrdinalIgnoreCase))
                {
                    ruleName = i.FirewallRuleName ?? "";
                    break;
                }
            }

            if (string.IsNullOrEmpty(ruleName))
            {
                ruleName = $"DNS_App_Bloqueo_{_selectedDomainForBlock.Replace(".", "_")}";
            }

            bool ok = FirewallManager.UnblockDomainOrIp(ruleName);
            if (ok)
            {
                _db.UpdateFirewallStatus(_selectedDomainForBlock, "", 0);
                LoadData();
                MessageBox.Show("Regla de Firewall eliminada.", "Desbloqueado", MessageBoxButtons.OK, MessageBoxIcon.Information);
            }
            else
            {
                MessageBox.Show("Error al eliminar regla de firewall.", "Error", MessageBoxButtons.OK, MessageBoxIcon.Error);
            }
        }
    }
}
