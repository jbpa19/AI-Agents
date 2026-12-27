"""
Agente Analista de Proyectos.

Utiliza cálculos EVM deterministas y un modelo LLM
para interpretar los resultados.
"""

from interfaces.llm_provider import LLMProvider
from providers.factory import create_llm_provider
from tools.project_kpi import print_evm_report
from tools.isolated_evm import calculate_evm_isolated as calculate_evm
import re
import math
from config import ANALYST_CONFIG

from interfaces.validator import ValidationStatus
from validators.evm import EVMQualitativeValidator
from validators.llm_integrity import LLMIntegrityValidator


def generate_evm_findings(results: dict) -> str:
    """
    Genera conclusiones objetivas a partir de los indicadores EVM.
    No utiliza inteligencia artificial.
    """

    findings = []

    # Análisis de costos
    if results["CPI"] < 1:
        findings.append(
            "COSTOS: Desempeño desfavorable. "
            f"El CPI es {results['CPI']:.3f}. "
            f"El valor ganado es inferior al costo real "
            f"por {abs(results['CV']):,.2f}."
        )
    elif results["CPI"] > 1:
        findings.append(
            "COSTOS: Desempeño favorable. "
            f"El CPI es {results['CPI']:.3f}."
        )
    else:
        findings.append(
            "COSTOS: Desempeño conforme al presupuesto. "
            "El CPI es 1.000."
        )

    # Análisis del cronograma
    if results["SPI"] < 1:
        findings.append(
            "CRONOGRAMA: Desempeño inferior al planificado. "
            f"El SPI es {results['SPI']:.3f}. "
            f"El valor ganado es inferior al valor planificado "
            f"por {abs(results['SV']):,.2f} unidades monetarias."
        )
    elif results["SPI"] > 1:
        findings.append(
            "CRONOGRAMA: Desempeño superior al planificado. "
            f"El SPI es {results['SPI']:.3f}."
        )
    else:
        findings.append(
            "CRONOGRAMA: Desempeño conforme al plan. "
            "El SPI es 1.000."
        )

    # Pronóstico financiero
    if results["VAC"] < 0:
        findings.append(
            "PRONÓSTICO: Se proyecta un costo superior "
            f"al presupuesto por {abs(results['VAC']):,.2f}."
        )
    elif results["VAC"] > 0:
        findings.append(
            "PRONÓSTICO: Se proyecta un costo inferior "
            f"al presupuesto por {results['VAC']:,.2f}."
        )
    else:
        findings.append(
            "PRONÓSTICO: El costo estimado coincide con el BAC."
        )

    findings.append(
        "LIMITACIÓN: Los indicadores EVM no identifican por sí "
        "solos las causas de las desviaciones ni permiten "
        "determinar directamente los días de retraso."
    )

    return "\n".join(
        f"- {finding}" for finding in findings
    )


def validate_qualitative_analysis(text: str) -> tuple:
    """Adaptador compatible con la interfaz anterior."""

    result = EVMQualitativeValidator().validate(text)

    return (
        result.status == ValidationStatus.VALID,
        result.errors
    )


def generate_qualitative_context(results: dict) -> str:
    """
    Prepara información cualitativa para el LLM.
    No transmite cifras ni abreviaturas EVM.
    """

    context = []

    # Evaluación del desempeño de costos
    if results["CPI"] < 1:
        context.append(
            "Desempeño de costos: desfavorable."
        )
    elif results["CPI"] > 1:
        context.append(
            "Desempeño de costos: favorable."
        )
    else:
        context.append(
            "Desempeño de costos: conforme al presupuesto."
        )

    # Evaluación del desempeño del cronograma
    if results["SPI"] < 1:
        context.append(
            "Desempeño del cronograma: inferior al planificado."
        )
    elif results["SPI"] > 1:
        context.append(
            "Desempeño del cronograma: superior al planificado."
        )
    else:
        context.append(
            "Desempeño del cronograma: conforme al plan."
        )

    # Evaluación del pronóstico financiero
    if results["VAC"] < 0:
        context.append(
            "Pronóstico financiero: se estima un costo "
            "superior al presupuesto."
        )
    elif results["VAC"] > 0:
        context.append(
            "Pronóstico financiero: se estima un costo "
            "inferior al presupuesto."
        )
    else:
        context.append(
            "Pronóstico financiero: se estima un costo "
            "igual al presupuesto."
        )

    context.append(
        "Limitación: la información disponible no permite "
        "identificar por sí sola las causas de las desviaciones."
    )

    context.append(
        "El pronóstico supone que el rendimiento de costos "
        "actual continuará."
    )

    return "\n".join(
        f"- {item}" for item in context
    )

llm: LLMProvider = create_llm_provider(ANALYST_CONFIG)

def analyze_project(
    planned_value: float,
    earned_value: float,
    actual_cost: float,
    budget_at_completion: float
) -> str:
    """
    Calcula indicadores EVM y genera un análisis profesional.
    """

    print("\n[ANALISTA] Recibiendo datos del proyecto...")

    try:
        # 1. Cálculo matemático mediante Python
        results = calculate_evm(
            planned_value=planned_value,
            earned_value=earned_value,
            actual_cost=actual_cost,
            budget_at_completion=budget_at_completion
        )

        print("[ANALISTA] Indicadores EVM calculados correctamente.")

        # 2. Mostrar resultados
        print_evm_report(results)

        # 3. Generar conclusiones objetivas con Python
        findings = generate_evm_findings(results)

        print("\n[ANALISTA] Conclusiones objetivas generadas.")

        # 4. Preparar datos para el modelo de IA



        qualitative_context = generate_qualitative_context(results)

        prompt = f"""
        Analiza este proyecto:

        {qualitative_context}

        Escribe tres viñetas:
        - Interpretación.
        - Recomendación.
        - Información necesaria.

        Máximo cuarenta palabras en total.
        Sin cifras, indicadores EVM ni afirmaciones temporales.
        Respeta los hechos. No inventes causas.
        Presenta hipótesis como posibilidades.
        Responde en español.
        """

        # 5. Interpretación mediante el LLM
        print("\n[ANALISTA] Interpretando indicadores con el LLM...")

        try:
            response = llm.invoke(prompt)

            # Metadatos normalizados del proveedor
            metadata = response.metadata

            done_reason = metadata.finish_reason

            print("\n========== MÉTRICAS DEL LLM ==========")

            print(f"Proveedor: {metadata.provider or 'No disponible'}")
            print(f"Modelo: {metadata.model or 'No disponible'}")

            # Métricas temporales
            time_metrics = [
                ("Tiempo total", metadata.total_time_seconds),
                ("Tiempo de carga", metadata.load_time_seconds),
                ("Procesamiento del prompt", metadata.prompt_time_seconds),
                ("Tiempo de generación", metadata.generation_time_seconds),
            ]

            for label, value in time_metrics:
                if value is None:
                    print(f"{label}: No disponible")
                else:
                    print(f"{label}: {value:.3f} s")

            # Métricas de consumo
            token_metrics = [
                ("Tokens del prompt", metadata.input_tokens),
                ("Tokens generados", metadata.output_tokens),
            ]

            for label, value in token_metrics:
                if value is None:
                    print(f"{label}: No disponible")
                else:
                    print(f"{label}: {value}")

            # Velocidad de generación
            generation_time = metadata.generation_time_seconds
            output_tokens = metadata.output_tokens

            tokens_per_second = None

            if (
                generation_time is not None
                and generation_time > 0
                and output_tokens is not None
            ):
                try:
                    speed = output_tokens / generation_time

                    if math.isfinite(speed):
                        tokens_per_second = speed

                except (OverflowError, ZeroDivisionError):
                    pass

            if tokens_per_second is None:
                print("Velocidad: No disponible")
            else:
                print(f"Velocidad: {tokens_per_second:.2f} tokens/s")

            print(
                f"Motivo de finalización: "
                f"{done_reason or 'No disponible'}"
            )

            print("========================================")

            analysis_text = response.content

            # Control independiente de integridad LLM
            integrity = LLMIntegrityValidator().validate(response)

            if integrity.status in (
                ValidationStatus.INVALID,
                ValidationStatus.INDETERMINATE
            ):
                is_valid = False
                validation_errors = integrity.errors

            else:
                for warning in integrity.warnings:
                    print(f"[ADVERTENCIA] {warning}")

                is_valid, validation_errors = (
                    validate_qualitative_analysis(analysis_text)
                )

            if is_valid:
                analysis_section = analysis_text
            else:
                validation_details = "\n".join(
                    f"- {error}" for error in validation_errors
                )

                analysis_section = (
                    "ANÁLISIS CUALITATIVO RECHAZADO\n"
                    "El contenido no superó el control de calidad.\n"
                    f"{validation_details}\n"
                    "Se conserva el informe objetivo generado por Python."
                )

        except Exception:
            analysis_section = (
                "ANÁLISIS CUALITATIVO NO DISPONIBLE\n"
                "No fue posible completar la interpretación mediante el LLM.\n"
                "Se conserva el informe objetivo generado por Python."
            )

        return f"""
========== CONCLUSIONES OBJETIVAS (PYTHON) ==========

{findings}

========== ANÁLISIS CUALITATIVO (LLM) ==========

{analysis_section}

====================================================
"""

    except ValueError as error:
        return f"Error en los datos del proyecto: {error}"

    except Exception as error:
        return f"Error durante el análisis: {error}"


if __name__ == "__main__":

    print("\nSISTEMA DE ANÁLISIS DE PROYECTOS")

    try:
        pv = float(input("Valor planificado (PV): "))
        ev = float(input("Valor ganado (EV): "))
        ac = float(input("Costo real (AC): "))
        bac = float(input("Presupuesto total (BAC): "))

        report = analyze_project(pv, ev, ac, bac)

        print(report)

    except ValueError as error:
        print("\nError en los datos:", error)
