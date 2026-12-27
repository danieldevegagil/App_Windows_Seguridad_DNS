using System;
using System.Drawing;
using System.Windows.Forms;
using DnsSecurityCore;

namespace DnsSecurityApp
{
    public partial class SettingsForm : Form
    {
        private DatabaseManager _db;
        private TextBox txtApiKey;
        private ComboBox cmbProvider;
        private TextBox txtEndpoint;
        private TextBox txtModel;
        private Button btnSave;

        public SettingsForm(DatabaseManager db)
        {
            _db = db;
            SetupUI();
            LoadValues();
        }

        private void SetupUI()
        {
            this.Text = "Configuración de IA y Proveedor";
            this.Size = new Size(450, 320);
            this.StartPosition = FormStartPosition.CenterParent;
            this.FormBorderStyle = FormBorderStyle.FixedDialog;
            this.MaximizeBox = false;
            this.MinimizeBox = false;

            var lblProvider = new Label { Text = "Proveedor:", Location = new Point(20, 20), AutoSize = true };
            cmbProvider = new ComboBox { Location = new Point(140, 18), Width = 260 };
            cmbProvider.Items.AddRange(new object[] { "Gemini" });
            cmbProvider.SelectedIndex = 0;

            var lblApiKey = new Label { Text = "API Key:", Location = new Point(20, 65), AutoSize = true };
            txtApiKey = new TextBox { Location = new Point(140, 63), Width = 260, UseSystemPasswordChar = true };

            var lblEndpoint = new Label { Text = "Endpoint URL:", Location = new Point(20, 110), AutoSize = true };
            txtEndpoint = new TextBox { Location = new Point(140, 108), Width = 260 };

            var lblModel = new Label { Text = "Modelo:", Location = new Point(20, 155), AutoSize = true };
            txtModel = new TextBox { Location = new Point(140, 153), Width = 260 };

            btnSave = new Button
            {
                Text = "Guardar Configuración",
                Location = new Point(140, 210),
                Width = 160,
                Height = 35,
                BackColor = Color.DarkGreen,
                ForeColor = Color.White,
                Font = new Font(Font, FontStyle.Bold)
            };
            btnSave.Click += BtnSave_Click;

            this.Controls.Add(lblProvider);
            this.Controls.Add(cmbProvider);
            this.Controls.Add(lblApiKey);
            this.Controls.Add(txtApiKey);
            this.Controls.Add(lblEndpoint);
            this.Controls.Add(txtEndpoint);
            this.Controls.Add(lblModel);
            this.Controls.Add(txtModel);
            this.Controls.Add(btnSave);
        }

        private void LoadValues()
        {
            txtApiKey.Text = _db.GetSetting("GeminiApiKey") ?? "";
            txtEndpoint.Text = _db.GetSetting("GeminiEndpoint") ?? "https://generativelanguage.googleapis.com/v1beta/models/gemini-3.5-flash-lite:generateContent";
            txtModel.Text = _db.GetSetting("GeminiModel") ?? "gemini-3.5-flash-lite";
        }

        private void BtnSave_Click(object? sender, EventArgs e)
        {
            _db.SetSetting("GeminiApiKey", txtApiKey.Text.Trim());
            _db.SetSetting("GeminiEndpoint", txtEndpoint.Text.Trim());
            _db.SetSetting("GeminiModel", txtModel.Text.Trim());
            MessageBox.Show("Configuración guardada correctamente.", "Éxito", MessageBoxButtons.OK, MessageBoxIcon.Information);
            this.Close();
        }
    }
}
