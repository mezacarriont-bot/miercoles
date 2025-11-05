import tkinter as tk
from tkinter import messagebox, ttk, filedialog
import ast
import matplotlib.pyplot as plt
from matplotlib.backends.backend_tkagg import FigureCanvasTkAgg
import pandas as pd
import os

# Aseguramos que el archivo log_generator esté disponible.
from log_generator import write_logs_to_file 

# --- BACKEND: CLASE DE ANALISIS ---

class LogAnalyzer:
    def __init__(self, log_file="bcp_server.log"):
        self.log_file = log_file
        self.logs = self._load_logs()
        self.df = pd.DataFrame(self.logs)

    def _load_logs(self):
        """Carga y parsea el archivo de logs."""
        parsed_logs = []
        
        # Verifica si el archivo existe, si no, lo crea
        if not os.path.exists(self.log_file):
            try:
                write_logs_to_file(count=100, mode='STABLE')
                messagebox.showinfo("Información", "Se ha creado un nuevo archivo de logs con datos de prueba.")
            except Exception as e:
                messagebox.showerror("Error", f"No se pudo crear el archivo de logs: {str(e)}")
                return parsed_logs
        
        try:
            with open(self.log_file, 'r', encoding='utf-8') as f:
                for line_num, line in enumerate(f, 1):
                    try:
                        log_entry = ast.literal_eval(line.strip())
                        # Validación básica de la estructura del log
                        required_fields = ['timestamp', 'trans_id', 'user_id', 'ip', 'route', 'status', 'latency_ms', 'message']
                        if all(field in log_entry for field in required_fields):
                            parsed_logs.append(log_entry)
                        else:
                            print(f"Advertencia: Log en línea {line_num} no contiene todos los campos requeridos")
                    except (SyntaxError, ValueError) as e:
                        print(f"Error al parsear línea {line_num}: {str(e)}")
                        continue
                    except Exception as e:
                        print(f"Error inesperado en línea {line_num}: {str(e)}")
                        continue
                        
            if not parsed_logs:
                messagebox.showwarning("Advertencia", "No se encontraron logs válidos en el archivo.")
                
        except FileNotFoundError:
            messagebox.showerror("Error", f"No se encontró el archivo de logs: {self.log_file}")
        except PermissionError:
            messagebox.showerror("Error", f"Sin permisos para leer el archivo: {self.log_file}")
        except Exception as e:
            messagebox.showerror("Error", f"Error al leer el archivo de logs: {str(e)}")
            
        return parsed_logs
    
    def analyze_data(self, df=None):
        """Realiza análisis de rendimiento y seguridad."""
        if df is None:
            df = self.df
        
        if df.empty:
            return None, None
            
        # 1. RENDIMIENTO
        avg_latency = df['latency_ms'].mean()
        status_counts = df['status'].value_counts().to_dict()
        error_5xx_count = status_counts.get(500, 0) + status_counts.get(503, 0)
        
        # 2. SEGURIDAD (Detección de Brute-Force: más de 5 fallos 401)
        failed_logins = df[df['status'] == 401]
        brute_force_ips = failed_logins['ip'].value_counts()
        security_breach = brute_force_ips[brute_force_ips >= 5]
        
        metrics = {
            'total_logs': len(df),
            'avg_latency': f"{avg_latency:.2f} ms",
            'error_5xx_count': error_5xx_count,
            'brute_force_ips': security_breach.to_dict()
        }
        
        return metrics, status_counts

# --- FRONTEND: VENTANA DE LOGIN ---

class LoginWindow(tk.Toplevel):
    def __init__(self, master, on_success):
        super().__init__(master)
        self.title("Acceso Seguro BCP Logs")
        self.on_success = on_success
        self.transient(master)
        self.grab_set()
        self.protocol("WM_DELETE_WINDOW", self._on_closing)
        self.geometry("350x200")
        self.configure(padx=10, pady=10)
        
        ttk.Label(self, text="🔑 Sistema de Análisis Seguro", font=('Helvetica', 14, 'bold')).pack(pady=10)

        # Configuración de los campos
        ttk.Label(self, text="Usuario: (secops)").pack(fill='x', pady=2)
        self.username_entry = ttk.Entry(self)
        self.username_entry.pack(fill='x', pady=2)
        
        ttk.Label(self, text="Contraseña: (bcp2025)").pack(fill='x', pady=2)
        self.password_entry = ttk.Entry(self, show="*")
        self.password_entry.pack(fill='x', pady=2)
        
        ttk.Button(self, text="Iniciar Sesión", command=self._authenticate).pack(pady=10)

    def _authenticate(self):
        """Lógica de autenticación (Simulación)."""
        user = self.username_entry.get()
        password = self.password_entry.get()

        # Credenciales fijas para demo
        if user == "secops" and password == "bcp2025":
            self.on_success()
            self.destroy()
        else:
            messagebox.showerror("Error", "Usuario o contraseña incorrectos. Acceso denegado.")
            
    def _on_closing(self):
        """Cierra la aplicación si se cierra la ventana de login."""
        self.master.destroy()

# --- FRONTEND: APLICACION PRINCIPAL ---

class LogAnalyzerApp:
    def __init__(self, master):
        self.master = master
        master.title("BCP Log Analyzer - Acceso Bloqueado")
        master.geometry("1x1") 
        
        self.analyzer = LogAnalyzer()
        self.current_df = self.analyzer.df.copy()
        
        # 1. Iniciar el proceso de login al arrancar
        self.login_window = LoginWindow(master, self._setup_main_dashboard)

    def _setup_main_dashboard(self):
        """Inicializa el dashboard principal SOLO después de login exitoso."""
        
        self.master.title("BCP Log Analyzer - Dashboard Operacional y de Seguridad")
        self.master.geometry("1200x800")
        
        self._setup_styles()
        self._create_widgets()
        self._update_data()
        
    def _setup_styles(self):
        self.style = ttk.Style()
        self.style.theme_use('clam')
        self.style.configure('Title.TLabel', font=('Helvetica', 16, 'bold'), foreground='#004A99')
        self.style.configure('Metric.TLabel', font=('Helvetica', 12, 'bold'), background='#E0EAF4', padding=5)
        self.style.configure('Alert.TLabel', font=('Helvetica', 12, 'bold'), background='red', foreground='white', padding=5)

    def _create_widgets(self):
        
        # --- 1. Panel Superior: Métricas Críticas y Alertas ---
        top_frame = ttk.Frame(self.master, padding="10")
        top_frame.pack(fill='x')
        
        ttk.Label(top_frame, text="Indicadores Críticos y Alertas (BCP)", style='Title.TLabel').pack(pady=5)
        
        self.metrics_labels = {}
        metric_names = ['Total Logs', 'Latencia Media', 'Errores 5XX', 'Alerta SEGURIDAD']
        for i, name in enumerate(metric_names):
            frame = ttk.Frame(top_frame)
            frame.pack(side='left', padx=10, pady=5, fill='x', expand=True)
            
            ttk.Label(frame, text=name, anchor='center').pack(fill='x')
            style_name = 'Metric.TLabel' if name != 'Alerta SEGURIDAD' else 'Alert.TLabel'
            self.metrics_labels[name] = ttk.Label(frame, text="N/A", style=style_name, anchor='center')
            self.metrics_labels[name].pack(fill='x', pady=2)

        # --- 2. Panel Central: Gráficos de Visualización ---
        chart_frame = ttk.Frame(self.master, padding="10")
        chart_frame.pack(fill='x')
        
        self.fig, self.ax = plt.subplots(1, 2, figsize=(10, 4))
        self.canvas = FigureCanvasTkAgg(self.fig, master=chart_frame)
        self.canvas_widget = self.canvas.get_tk_widget()
        self.canvas_widget.pack(fill='both', expand=True)

        # --- 3. Panel Inferior: Búsqueda, Filtros y Logs Crudos ---
        bottom_frame = ttk.Frame(self.master, padding="10")
        bottom_frame.pack(fill='both', expand=True)
        
        # Búsqueda y Exportación
        search_frame = ttk.Frame(bottom_frame)
        search_frame.pack(fill='x', pady=5)
        
        ttk.Label(search_frame, text="Buscar ID de Transacción/IP:").pack(side='left', padx=5)
        self.search_entry = ttk.Entry(search_frame, width=30)
        self.search_entry.pack(side='left', padx=5)
        ttk.Button(search_frame, text="Buscar (Trazabilidad)", command=self._filter_logs).pack(side='left', padx=5)
        ttk.Button(search_frame, text="Restablecer Filtros", command=self._reset_logs).pack(side='left', padx=5)
        
        # Botones de Simulación y Control
        ttk.Button(search_frame, text="Generar Incidente", command=lambda: write_logs_to_file(count=20, mode='INCIDENT')).pack(side='left', padx=15)
        ttk.Button(search_frame, text="Reiniciar Sistema", command=self._reset_system_logs, style='Alert.TLabel').pack(side='left', padx=5)
        
        ttk.Button(search_frame, text="Exportar CSV Visible", command=self._export_csv).pack(side='right', padx=10)

        # Listado de Logs (Treeview para formato de tabla)
        log_columns = ('timestamp', 'trans_id', 'user_id', 'ip', 'route', 'status', 'latency_ms', 'message')
        self.log_tree = ttk.Treeview(bottom_frame, columns=log_columns, show='headings')
        for col in log_columns:
            self.log_tree.heading(col, text=col.replace('_', ' ').title())
            self.log_tree.column(col, anchor='w', width=100)
        self.log_tree.column('timestamp', width=150)
        self.log_tree.column('message', width=250)
        self.log_tree.column('route', width=150)
        self.log_tree.pack(fill='both', expand=True)
        
        # Botón de Actualización para la simulación
        ttk.Button(self.master, text="Recargar y Analizar Logs", command=self._update_data).pack(pady=10)
    
    # Resto de métodos de la aplicación (omitidos por brevedad pero mantienen su contenido original)

    def _plot_charts(self, status_counts):
        """Dibuja los gráficos de Latencia y Distribución de Estados."""
        self.ax[0].clear()
        self.ax[1].clear()
        
        # Gráfico 1: Distribución de Códigos de Estado
        labels = status_counts.keys()
        sizes = status_counts.values()
        colors = ['green' if x == 200 else 'red' if x >= 500 else 'orange' for x in labels]
        
        self.ax[0].pie(sizes, labels=labels, autopct='%1.1f%%', colors=colors, startangle=90)
        self.ax[0].set_title("Distribución de Códigos de Estado", fontsize=10)
        self.ax[0].axis('equal') 

        # Gráfico 2: Latencia de las Transacciones (Serie de Tiempo)
        df_plot = self.current_df.tail(50).set_index('timestamp')
        self.ax[1].plot(df_plot.index, df_plot['latency_ms'], color='blue', marker='.')
        self.ax[1].set_title("Latencia de Transacciones (ms)", fontsize=10)
        self.ax[1].tick_params(axis='x', rotation=45, labelsize=7)
        self.ax[1].set_ylabel('Latencia (ms)')
        self.ax[1].grid(True)
        
        self.fig.tight_layout()
        self.canvas.draw()
        
    def _update_metrics(self, metrics):
        """Actualiza los indicadores críticos de la parte superior."""
        
        # 1. Total de Logs con formato de número
        total_logs = f"{metrics['total_logs']:,}"
        self.metrics_labels['Total Logs']['text'] = total_logs
        
        # 2. Latencia Media con clasificación
        latency_value = float(metrics['avg_latency'].split()[0])
        if latency_value > 1000:
            latency_color = 'red'
            latency_text = f"⚠️ {metrics['avg_latency']}"
        elif latency_value > 500:
            latency_color = 'orange'
            latency_text = f"⚡ {metrics['avg_latency']}"
        else:
            latency_color = 'green'
            latency_text = f"✓ {metrics['avg_latency']}"
        self.metrics_labels['Latencia Media']['text'] = latency_text
        self.metrics_labels['Latencia Media'].configure(background=latency_color)
        
        # 3. Alerta 5XX (Rendimiento)
        count_5xx = metrics['error_5xx_count']
        if count_5xx >= 10:
            color_5xx = 'red'
            error_text = f"⚠️ {count_5xx} errores críticos"
        elif count_5xx > 0:
            color_5xx = 'orange'
            error_text = f"⚡ {count_5xx} errores"
        else:
            color_5xx = 'green'
            error_text = "✓ Sin errores"
        self.metrics_labels['Errores 5XX']['text'] = error_text
        self.metrics_labels['Errores 5XX'].configure(background=color_5xx)
        
        # 4. Alerta de Seguridad (Brute-Force)
        if metrics['brute_force_ips']:
            ips_alert = ", ".join(metrics['brute_force_ips'].keys())
            alert_msg = f"🚨 ATAQUE DETECTADO\nIPs: {ips_alert}"
            self.metrics_labels['Alerta SEGURIDAD']['text'] = alert_msg
            self.metrics_labels['Alerta SEGURIDAD'].configure(background='red')
        else:
            self.metrics_labels['Alerta SEGURIDAD']['text'] = "✓ NORMAL"
            self.metrics_labels['Alerta SEGURIDAD'].configure(background='green')
            
    def _populate_treeview(self, df):
        """Limpia el treeview y lo rellena con los datos del DataFrame."""
        for item in self.log_tree.get_children():
            self.log_tree.delete(item)
            
        for index, row in df.iterrows():
            tag = 'error_row' if row['status'] >= 500 else ''
            self.log_tree.insert('', 'end', values=(
                row['timestamp'], row['trans_id'], row['user_id'], row['ip'],
                row['route'], row['status'], row['latency_ms'], row['message']
            ), tags=(tag,))
        
        self.log_tree.tag_configure('error_row', background='#FFCCCC', foreground='black')

    def _update_data(self):
        """Función principal para recargar, analizar y actualizar la UI."""
        self.analyzer = LogAnalyzer()
        self.current_df = self.analyzer.df.copy()

        metrics, status_counts = self.analyzer.analyze_data(self.current_df)
        
        if metrics:
            self._update_metrics(metrics)
            self._plot_charts(status_counts)
            self._populate_treeview(self.current_df.tail(200))

    def _filter_logs(self):
        """Filtra el Treeview por IP o ID de transacción (Trazabilidad)."""
        search_term = self.search_entry.get().strip()
        if not search_term:
            return
            
        filtered_df = self.analyzer.df[
            (self.analyzer.df['trans_id'].str.contains(search_term, case=False)) |
            (self.analyzer.df['ip'].str.contains(search_term, case=False)) |
            (self.analyzer.df['message'].str.contains(search_term, case=False))
        ]
        
        self.current_df = filtered_df
        self._populate_treeview(filtered_df)
        
        metrics, status_counts = self.analyzer.analyze_data(filtered_df)
        if metrics:
            self._update_metrics(metrics)
            
    def _reset_logs(self):
        """Restablece solo los filtros de la vista."""
        self.search_entry.delete(0, tk.END)
        self.current_df = self.analyzer.df.copy()
        self._update_data()

    def _reset_system_logs(self):
        """NUEVA FUNCIÓN: Borra el archivo de logs y genera un lote inicial nuevo."""
        
        # 1. Borrar el contenido del archivo
        try:
            with open("bcp_server.log", 'w') as f:
                f.write('')
            messagebox.showinfo("Reiniciado", "Logs borrados exitosamente. Generando logs estables.")
        except Exception as e:
            messagebox.showerror("Error", f"No se pudo borrar el archivo de logs: {e}")
            return

        # 2. Generar logs estables de nuevo
        write_logs_to_file(count=100, mode='STABLE')
        
        # 3. Recargar la interfaz
        self.search_entry.delete(0, tk.END)
        self._update_data()
        
    def _export_csv(self):
        """Exporta los logs visibles (current_df) a CSV."""
        from tkinter import filedialog
        
        if self.current_df.empty:
            messagebox.showwarning("Exportación", "No hay datos para exportar.")
            return
            
        file_path = filedialog.asksaveasfilename(defaultextension=".csv",
                                                 filetypes=[("CSV files", "*.csv")])
        if file_path:
            self.current_df.to_csv(file_path, index=False)
            messagebox.showinfo("Exportación", f"Datos exportados a:\n{file_path}")

if __name__ == '__main__':
    root = tk.Tk()
    app = LogAnalyzerApp(root)
    root.mainloop()