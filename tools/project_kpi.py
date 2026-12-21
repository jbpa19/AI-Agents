"""
Indicadores EVM (Earned Value Management).

Los cálculos son deterministas y no dependen de un modelo de IA.

Fórmulas:
    CV  = EV - AC
    CPI = EV / AC
    SV  = EV - PV
    SPI = EV / PV
    EAC = BAC / CPI
    ETC = EAC - AC
    VAC = BAC - EAC

Nota:
EAC = BAC / CPI supone que el rendimiento de costos
observado continuará durante el resto del proyecto.
"""

import math


def calculate_evm(
    planned_value: float,
    earned_value: float,
    actual_cost: float,
    budget_at_completion: float
) -> dict:
    """
    Calcula indicadores básicos de gestión del valor ganado.

    Parámetros:
        planned_value (PV): Valor planificado.
        earned_value (EV): Valor ganado.
        actual_cost (AC): Costo real.
        budget_at_completion (BAC): Presupuesto total aprobado.

    Retorna:
        Diccionario con los indicadores EVM calculados.
    """

    values = {
        "PV": planned_value,
        "EV": earned_value,
        "AC": actual_cost,
        "BAC": budget_at_completion
    }

    for name, value in values.items():

        if isinstance(value, bool):
            raise ValueError(f"{name} debe ser un número.")

        try:
            number = float(value)
        except (TypeError, ValueError):
            raise ValueError(f"{name} debe ser un número válido.")

        if not math.isfinite(number):
            raise ValueError(f"{name} debe ser un número finito.")

        if number < 0:
            raise ValueError(f"{name} no puede ser negativo.")

        values[name] = number

    pv = values["PV"]
    ev = values["EV"]
    ac = values["AC"]
    bac = values["BAC"]

    if pv <= 0:
        raise ValueError("PV debe ser mayor que cero para calcular SPI.")

    if ac <= 0:
        raise ValueError("AC debe ser mayor que cero para calcular CPI.")

    if bac <= 0:
        raise ValueError("BAC debe ser mayor que cero para calcular EAC.")

    if ev > bac:
        raise ValueError("EV no puede superar BAC en este cálculo.")

    # Variaciones
    cv = ev - ac
    sv = ev - pv

    # Índices de rendimiento
    cpi = ev / ac
    spi = ev / pv

    # Pronóstico de costos

    if cpi <= 0:
        raise ValueError(
            "No se puede calcular EAC cuando CPI es cero. "
            "Se requiere un valor ganado mayor que cero."
        )

    eac = bac / cpi
    etc = eac - ac
    vac = bac - eac

    return {
        "PV": pv,
        "EV": ev,
        "AC": ac,
        "BAC": bac,
        "CV": cv,
        "CPI": cpi,
        "SV": sv,
        "SPI": spi,
        "EAC": eac,
        "ETC": etc,
        "VAC": vac,
        "cost_status": interpret_index(cpi),
        "schedule_status": interpret_index(spi),
        "EAC_assumption": (
            "Se supone que el rendimiento de costos actual "
            "continuará durante el resto del proyecto."
        )
    }


def interpret_index(index: float) -> str:
    """Interpreta un índice CPI o SPI."""

    if index > 1:
        return "Favorable"

    if index < 1:
        return "Desfavorable"

    return "En línea con el plan"


def print_evm_report(results: dict) -> None:
    """Presenta los indicadores EVM en pantalla."""

    print("\n========== INFORME EVM ==========")

    descriptions = {
        "PV": "Valor planificado",
        "EV": "Valor ganado",
        "AC": "Costo real",
        "BAC": "Presupuesto al completar",
        "CV": "Variación de costo",
        "CPI": "Índice de rendimiento de costo",
        "SV": "Variación del cronograma",
        "SPI": "Índice de rendimiento del cronograma",
        "EAC": "Estimación al completar",
        "ETC": "Estimación para completar",
        "VAC": "Variación al completar"
    }

    for key, description in descriptions.items():
        print(f"{description:42} {results[key]:,.2f}")

    print("\n========== INTERPRETACIÓN ==========")
    print("Estado de costos:", results["cost_status"])
    print("Estado del cronograma:", results["schedule_status"])

    print("\nSupuesto del pronóstico:")
    print(results["EAC_assumption"])

    print("\nNota: SV es una variación expresada en valor monetario,")
    print("no representa directamente días de adelanto o retraso.")

    print("\n====================================")


if __name__ == "__main__":

    print("CALCULADORA DE INDICADORES EVM")

    try:
        pv = float(input("Valor planificado (PV): "))
        ev = float(input("Valor ganado (EV): "))
        ac = float(input("Costo real (AC): "))
        bac = float(input("Presupuesto total (BAC): "))

        results = calculate_evm(pv, ev, ac, bac)

        print_evm_report(results)
    except ValueError as error:
        print("\nError en los datos:", error)
