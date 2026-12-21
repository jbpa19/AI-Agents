"""
Configuración centralizada del sistema multiagente.

Permite gestionar los parámetros de cada agente
independientemente de su lógica funcional.
"""

# ==========================================
# CONFIGURACIÓN DEL AGENTE ANALISTA
# ==========================================

ANALYST_CONFIG = {
    "provider": "ollama",
    "model": "qwen3:1.7b",
    "temperature": 0.1,
    "reasoning": False,
    "num_predict": 200,
    "keep_alive": "30m",
}