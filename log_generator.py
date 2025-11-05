import random
import datetime
import time

def generate_log_line(status_mode='STABLE'):
    """Genera una línea de log estructurada para simulación financiera."""
    
    # Componentes Fijos
    now = datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    user_id = f"USR{random.randint(1000, 9999)}"
    # Generamos un ID de transacción único para trazabilidad
    trans_id = f"TRX{int(time.time() * 1000)}{random.randint(100, 999)}"
    
    # Rutas y Acciones Críticas
    critical_routes = ['/api/v1/transfer', '/api/v1/login', '/api/v1/saldo', '/admin/db_config']
    route = random.choice(critical_routes)
    
    # Definición de Modo de Funcionamiento (STABLE vs. INCIDENT)
    if status_mode == 'INCIDENT' and random.random() < 0.7:
        # Alto riesgo de error 5xx o ataque (70% de probabilidad en modo INCIDENT)
        status = random.choice([500, 401, 503, 403, 200])
        latency = random.randint(500, 3000) # Alta latencia
        # IP fija para simular ataque de fuerza bruta
        ip = "203.0.113.10" if status == 401 else f"192.168.{random.randint(1, 100)}.{random.randint(1, 254)}"
        
        if status == 500:
            message = "FATAL: Database timeout during transaction commit."
        elif status == 401:
            message = "SECURITY: Brute-force attempt. Login Failed."
        elif status == 403:
            message = "SECURITY: Access denied to privileged route."
        else:
            message = "Transaction Success (High Latency)."

    else:
        # Modo Estable
        status = random.choice([200] * 8 + [404] * 1 + [503] * 1) # 80% éxito
        latency = random.randint(100, 350) # Latencia baja
        ip = f"172.16.{random.randint(1, 254)}.{random.randint(1, 254)}"
        
        if status == 200:
            message = "Transaction Success."
        elif status == 404:
            message = "INFO: Resource Not Found."
        else:
            message = "Warning: Service load high."
    
    # Formato de Salida (JSON simple para fácil parseo)
    log_entry = {
        'timestamp': now,
        'trans_id': trans_id,
        'user_id': user_id,
        'ip': ip,
        'route': route,
        'status': status,
        'latency_ms': latency,
        'message': message
    }
    return log_entry

def write_logs_to_file(filename="bcp_server.log", count=100, mode='STABLE'):
    """Escribe logs generados al archivo."""
    with open(filename, 'a') as f:
        for _ in range(count):
            log_line = generate_log_line(mode)
            f.write(str(log_line) + '\n')