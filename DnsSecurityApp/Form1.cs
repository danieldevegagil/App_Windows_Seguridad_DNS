using System;
using System.Diagnostics;
using System.IO;
using System.Security.Principal;
using System.Drawing;
using System.Windows.Forms;
using DnsSecurityCore;

namespace DnsSecurityApp
{
    public partial class Form1 : Form
    {
        private DatabaseManager _db;
        private DnsEtwMonitor? _etwMonitor;
        private Label lblStatus;
        private ListBox lstQueries;
        private Button btnToggleProxy;
        private Button btnViewSummary;
        private Button btnForceAI;
        private Button btnImportSafeDomains;
        private MenuStrip menuStrip1;
        private ToolStripMenuItem menuConfig;
        private ToolStripMenuItem menuConfigApiKey;
        private System.Windows.Forms.Timer? _refreshTimer;
        private bool _isProxyRunning = false;

        // ** VERSION DE LA APLICACIÓN: año.mes.dia.hora.minuto **
        private static readonly string AppVersion = $"{DateTime.Now:yyyy.MM.dd.HH.mm}";

        public Form1()
        {
            // Auto-elevación a Administrador obligatoria para ETW
            var principal = new WindowsPrincipal(WindowsIdentity.GetCurrent());
            if (!principal.IsInRole(WindowsBuiltInRole.Administrator))
            {
                try
                {
                    var startInfo = new ProcessStartInfo
                    {
                        Verb = "runas",
                        FileName = Application.ExecutablePath,
                        UseShellExecute = true
                    };
                    Process.Start(startInfo);
                }
                catch
                {
                    MessageBox.Show(
                        "La aplicación requiere privilegios de Administrador para capturar eventos ETW del sistema DNS.\n\n" +
                        "Por favor, ejecute como Administrador.",
                        "Permisos necesarios", MessageBoxButtons.OK, MessageBoxIcon.Warning);
                }
                Environment.Exit(0);
                return;
            }

            InitializeComponent();
            _db = new DatabaseManager();
            SetupUI();
            SetupTimer();

            // Título con versión
            this.Text = $"App Windows Seguridad DNS - ETW & IA - v{AppVersion}";
        }

        private void SetupTimer()
        {
            _refreshTimer = new System.Windows.Forms.Timer { Interval = 3000 };
            _refreshTimer.Tick += (s, e) => {
                if (_isProxyRunning)
                {
                    RefreshRecentQueries();
                }
            };
            _refreshTimer.Start();
        }

        private void RefreshRecentQueries()
        {
            try
            {
                using var connection = new Microsoft.Data.Sqlite.SqliteConnection(_db.ConnectionString);
                connection.Open();
                var command = connection.CreateCommand();
                command.CommandText = "SELECT Timestamp, Domain, ProcessName, Status FROM DnsQueries ORDER BY Id DESC LIMIT 30;";
                
                using var reader = command.ExecuteReader();
                lstQueries.Items.Clear();
                while (reader.Read())
                {
                    string time = reader.GetString(0);
                    if (DateTime.TryParse(time, out var dt)) time = dt.ToLocalTime().ToString("HH:mm:ss");
                    string domain = reader.GetString(1);
                    string proc = reader.GetString(2);
                    string status = reader.GetString(3);

                    lstQueries.Items.Add($"[{time}] [{proc}] -> {domain} ({status})");
                }
            }
            catch (Exception ex)
            {
                AppLogger.Log($"Error refreshing queries UI: {ex.Message}");
            }
        }

        private void SetupUI()
        {
            this.Size = new Size(680, 540);
            this.StartPosition = FormStartPosition.CenterScreen;

            // Menu Strip
            menuStrip1 = new MenuStrip();
            menuConfig = new ToolStripMenuItem("Configuración");
            menuConfigApiKey = new ToolStripMenuItem("Configurar Proveedor e IA Key", null, (s, e) => {
                using var frm = new SettingsForm(_db);
                frm.ShowDialog();
            });
            menuConfig.DropDownItems.Add(menuConfigApiKey);
            menuStrip1.Items.Add(menuConfig);
            this.MainMenuStrip = menuStrip1;
            this.Controls.Add(menuStrip1);

            // Status & Toggle
            lblStatus = new Label { Text = "Estado ETW: Detenido", Location = new Point(20, 45), AutoSize = true, Font = new Font(Font, FontStyle.Bold) };
            
            btnToggleProxy = new Button { 
                Text = "Iniciar Protección", 
                Location = new Point(440, 40), 
                Width = 200, 
                Height = 35,
                BackColor = Color.DarkGreen,
                ForeColor = Color.White,
                Font = new Font(Font, FontStyle.Bold)
            };
            btnToggleProxy.Click += BtnToggleProxy_Click;

            // Summary Button (Base de datos / Resumen)
            btnViewSummary = new Button
            {
                Text = "Ver Resumen / Base de Datos",
                Location = new Point(20, 90),
                Width = 310,
                Height = 35,
                BackColor = Color.Navy,
                ForeColor = Color.White,
                Font = new Font(Font, FontStyle.Bold)
            };
            btnViewSummary.Click += (s, e) => {
                using var frm = new SummaryForm(_db);
                frm.ShowDialog();
            };

            // Force AI Analysis Button
            btnForceAI = new Button
            {
                Text = "Analizar con IA (Gemini)",
                Location = new Point(335, 90),
                Width = 305,
                Height = 35,
                BackColor = Color.DarkSlateGray,
                ForeColor = Color.White,
                Font = new Font(Font, FontStyle.Bold)
            };
            btnForceAI.Click += async (s, e) => {
                btnForceAI.Enabled = false;
                btnForceAI.Text = "Analizando con IA...";
                try
                {
                    _db.FlushBatch();
                    var analyzer = new GeminiAnalyzer(_db);
                    var (success, message) = await analyzer.AnalyzePendingQueriesAsync();
                    MessageBox.Show(message, success ? "Análisis IA Completo" : "Aviso de IA", MessageBoxButtons.OK, success ? MessageBoxIcon.Information : MessageBoxIcon.Warning);
                    RefreshRecentQueries();
                }
                catch (Exception ex)
                {
                    MessageBox.Show($"Error al forzar el análisis de IA: {ex.Message}", "Error", MessageBoxButtons.OK, MessageBoxIcon.Error);
                }
                finally
                {
                    btnForceAI.Enabled = true;
                    btnForceAI.Text = "Analizar con IA (Gemini)";
                }
            };

            // Import Safe Domains Button
            btnImportSafeDomains = new Button
            {
                Text = "Importar Dominios Seguros (TXT)",
                Location = new Point(20, 130),
                Width = 310,
                Height = 30,
                BackColor = Color.DarkOrange,
                ForeColor = Color.White,
                Font = new Font(Font, FontStyle.Bold)
            };
            btnImportSafeDomains.Click += (s, e) => {
                string filePath = Path.Combine(AppContext.BaseDirectory, "..", "..", "..", "data", "safe_domains.txt");
                if (!File.Exists(filePath))
                {
                    // Intentar ruta relativa al ejecutable
                    filePath = Path.Combine(AppDomain.CurrentDomain.BaseDirectory, "data", "safe_domains.txt");
                }
                int inserted = _db.ImportSafeDomainsFromFile(filePath);
                MessageBox.Show($"Dominios seguros importados: {inserted} nuevos.", "Importación Completa", MessageBoxButtons.OK, MessageBoxIcon.Information);
                RefreshRecentQueries();
            };

            // Queries List
            var lblQueries = new Label { Text = "Consultas DNS Monitoreadas en Tiempo Real (ETW):", Location = new Point(20, 140), AutoSize = true };
            lstQueries = new ListBox { Location = new Point(20, 165), Width = 620, Height = 300 };

            this.Controls.Add(lblStatus);
            this.Controls.Add(btnToggleProxy);
            this.Controls.Add(btnViewSummary);
            this.Controls.Add(btnForceAI);
            this.Controls.Add(btnImportSafeDomains);
            this.Controls.Add(lblQueries);
            this.Controls.Add(lstQueries);
        }

        private void BtnToggleProxy_Click(object? sender, EventArgs e)
        {
            if (!_isProxyRunning)
            {
                try
                {
                    _etwMonitor = new DnsEtwMonitor(_db);
                    _etwMonitor.Start();
                    
                    _isProxyRunning = true;
                    lblStatus.Text = "Estado ETW: Activo";
                    lblStatus.ForeColor = Color.Green;
                    btnToggleProxy.Text = "Detener Protección";
                    btnToggleProxy.BackColor = Color.DarkRed;
                    lstQueries.Items.Add("[*] Monitoreo ETW de DNS iniciado correctamente");
                }
                catch (Exception ex)
                {
                    MessageBox.Show($"No se pudo iniciar el monitoreo ETW.\n\nDetalles: {ex.Message}", "Error de Activación", MessageBoxButtons.OK, MessageBoxIcon.Error);
                    _etwMonitor = null;
                    _isProxyRunning = false;
                    lblStatus.Text = "Estado ETW: Detenido (Error)";
                    lblStatus.ForeColor = Color.Red;
                    btnToggleProxy.Text = "Iniciar Protección";
                    btnToggleProxy.BackColor = Color.DarkGreen;
                }
            }
            else
            {
                _etwMonitor?.Stop();
                _etwMonitor = null;
                _isProxyRunning = false;
                lblStatus.Text = "Estado ETW: Detenido";
                lblStatus.ForeColor = Color.Red;
                btnToggleProxy.Text = "Iniciar Protección";
                btnToggleProxy.BackColor = Color.DarkGreen;
                lstQueries.Items.Add("[*] Monitoreo ETW detenido");
            }
        }
    }
}
