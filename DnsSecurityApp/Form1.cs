using System;
using System.Drawing;
using System.Windows.Forms;
using DnsSecurityCore;

namespace DnsSecurityApp
{
    public partial class Form1 : Form
    {
        private DatabaseManager _db;
        private DnsProxyServer? _dnsProxy;
        private TextBox txtApiKey;
        private Button btnSaveKey;
        private Label lblStatus;
        private ListBox lstQueries;
        private Button btnToggleProxy;
        private bool _isProxyRunning = false;

        public Form1()
        {
            InitializeComponent();
            _db = new DatabaseManager();
            SetupUI();
            LoadSettings();
        }

        private void SetupUI()
        {
            this.Text = "App Windows Seguridad DNS - Gemini Flash Lite";
            this.Size = new Size(600, 450);
            this.StartPosition = FormStartPosition.CenterScreen;

            // API Key Section
            var lblKey = new Label { Text = "Gemini API Key:", Location = new Point(20, 20), AutoSize = true };
            txtApiKey = new TextBox { Location = new Point(130, 18), Width = 300, UseSystemPasswordChar = true };
            btnSaveKey = new Button { Text = "Guardar Key", Location = new Point(440, 17), Width = 100 };
            btnSaveKey.Click += BtnSaveKey_Click;

            // Proxy Status & Toggle
            lblStatus = new Label { Text = "Estado DNS Proxy: Detenido", Location = new Point(20, 60), AutoSize = true, Font = new Font(Font, FontStyle.Bold) };
            btnToggleProxy = new Button { Text = "Iniciar Protección DNS", Location = new Point(350, 55), Width = 190, Height = 30 };
            btnToggleProxy.Click += BtnToggleProxy_Click;

            // Queries List
            var lblQueries = new Label { Text = "Consultas DNS Monitoreadas:", Location = new Point(20, 100), AutoSize = true };
            lstQueries = new ListBox { Location = new Point(20, 125), Width = 520, Height = 250 };

            this.Controls.Add(lblKey);
            this.Controls.Add(txtApiKey);
            this.Controls.Add(btnSaveKey);
            this.Controls.Add(lblStatus);
            this.Controls.Add(btnToggleProxy);
            this.Controls.Add(lblQueries);
            this.Controls.Add(lstQueries);
        }

        private void LoadSettings()
        {
            string? key = _db.GetSetting("GeminiApiKey");
            if (!string.IsNullOrEmpty(key))
            {
                txtApiKey.Text = key;
            }
        }

        private void BtnSaveKey_Click(object? sender, EventArgs e)
        {
            string key = txtApiKey.Text.Trim();
            if (!string.IsNullOrEmpty(key))
            {
                _db.SetSetting("GeminiApiKey", key);
                MessageBox.Show("API Key guardada correctamente.", "Éxito", MessageBoxButtons.OK, MessageBoxIcon.Information);
            }
        }

        private void BtnToggleProxy_Click(object? sender, EventArgs e)
        {
            if (!_isProxyRunning)
            {
                _dnsProxy = new DnsProxyServer(_db, 5353);
                _dnsProxy.Start();
                _isProxyRunning = true;
                lblStatus.Text = "Estado DNS Proxy: Activo (Puerto 5353)";
                lblStatus.ForeColor = Color.Green;
                btnToggleProxy.Text = "Detener Protección";
                lstQueries.Items.Add("[*] Proxy DNS iniciado en puerto 5353");
            }
            else
            {
                _dnsProxy?.Stop();
                _isProxyRunning = false;
                lblStatus.Text = "Estado DNS Proxy: Detenido";
                lblStatus.ForeColor = Color.Red;
                btnToggleProxy.Text = "Iniciar Protección DNS";
                lstQueries.Items.Add("[*] Proxy DNS detenido");
            }
        }
    }
}
