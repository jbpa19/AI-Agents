
import unittest
from contextlib import redirect_stdout
from io import StringIO

from tools.project_kpi import (
    calculate_evm,
    interpret_index,
    print_evm_report
)


class TestProjectKPI(unittest.TestCase):

    def test_evm_calculations(self):
        """Verifica la exactitud de los indicadores EVM."""

        result = calculate_evm(80000, 70000, 75000, 100000)

        expected = {
            "PV": 80000,
            "EV": 70000,
            "AC": 75000,
            "BAC": 100000,
            "CV": -5000,
            "CPI": 0.9333333333333333,
            "SV": -10000,
            "SPI": 0.875,
            "EAC": 107142.85714285714,
            "ETC": 32142.85714285714,
            "VAC": -7142.85714285714
        }

        for key, value in expected.items():
            with self.subTest(indicator=key):
                self.assertAlmostEqual(
                    result[key], value, places=6
                )

    def test_unfavorable_performance(self):
        """Verifica un escenario desfavorable."""

        result = calculate_evm(80000, 70000, 75000, 100000)

        self.assertEqual(
            result["cost_status"], "Desfavorable"
        )
        self.assertEqual(
            result["schedule_status"], "Desfavorable"
        )
        self.assertLess(result["VAC"], 0)

    def test_favorable_performance(self):
        """Verifica un escenario favorable."""

        result = calculate_evm(60000, 75000, 60000, 100000)

        self.assertEqual(
            result["cost_status"], "Favorable"
        )
        self.assertEqual(
            result["schedule_status"], "Favorable"
        )
        self.assertAlmostEqual(result["CPI"], 1.25)
        self.assertAlmostEqual(result["SPI"], 1.25)
        self.assertAlmostEqual(result["EAC"], 80000)
        self.assertAlmostEqual(result["VAC"], 20000)

    def test_on_plan_performance(self):
        """Verifica un proyecto conforme al plan."""

        result = calculate_evm(50000, 50000, 50000, 100000)

        self.assertEqual(
            result["cost_status"], "En línea con el plan"
        )
        self.assertEqual(
            result["schedule_status"], "En línea con el plan"
        )
        self.assertEqual(result["CPI"], 1)
        self.assertEqual(result["SPI"], 1)
        self.assertEqual(result["CV"], 0)
        self.assertEqual(result["SV"], 0)
        self.assertEqual(result["VAC"], 0)

    def test_negative_values(self):
        """Verifica el rechazo de valores negativos."""

        cases = [
            (-80000, 70000, 75000, 100000),
            (80000, -70000, 75000, 100000),
            (80000, 70000, -75000, 100000),
            (80000, 70000, 75000, -100000)
        ]

        for data in cases:
            with self.subTest(data=data):
                with self.assertRaises(ValueError):
                    calculate_evm(*data)

    def test_zero_planned_value(self):
        """Previene una división por cero en SPI."""

        with self.assertRaisesRegex(ValueError, "PV"):
            calculate_evm(0, 70000, 75000, 100000)

    def test_zero_actual_cost(self):
        """Previene una división por cero en CPI."""

        with self.assertRaisesRegex(ValueError, "AC"):
            calculate_evm(80000, 70000, 0, 100000)

    def test_zero_budget(self):
        """Verifica el rechazo de un presupuesto nulo."""

        with self.assertRaisesRegex(ValueError, "BAC"):
            calculate_evm(80000, 70000, 75000, 0)

    def test_zero_earned_value(self):
        """Previene una división por cero en EAC."""

        with self.assertRaisesRegex(ValueError, "EAC"):
            calculate_evm(80000, 0, 75000, 100000)

    def test_earned_value_exceeds_budget(self):
        """Verifica que EV no supere BAC."""

        with self.assertRaisesRegex(ValueError, "EV"):
            calculate_evm(80000, 120000, 75000, 100000)

    def test_invalid_numeric_values(self):
        """Verifica el rechazo de entradas inválidas."""

        invalid_values = [
            "texto",
            None,
            True,
            False,
            float("nan"),
            float("inf"),
            float("-inf")
        ]

        for value in invalid_values:
            for position in range(4):
                data = [80000, 70000, 75000, 100000]
                data[position] = value

                with self.subTest(
                    value=value, position=position
                ):
                    with self.assertRaises(ValueError):
                        calculate_evm(*data)

    def test_numeric_strings(self):
        """Verifica la conversión de cadenas numéricas."""

        result = calculate_evm(
            "80000", "70000", "75000", "100000"
        )

        self.assertEqual(result["PV"], 80000)
        self.assertEqual(result["EV"], 70000)
        self.assertEqual(result["AC"], 75000)
        self.assertEqual(result["BAC"], 100000)

    def test_interpret_index(self):
        """Verifica la interpretación de los índices."""

        self.assertEqual(
            interpret_index(1.25), "Favorable"
        )
        self.assertEqual(
            interpret_index(0.75), "Desfavorable"
        )
        self.assertEqual(
            interpret_index(1.0), "En línea con el plan"
        )

    def test_forecast_assumption(self):
        """Verifica la documentación del pronóstico."""

        result = calculate_evm(80000, 70000, 75000, 100000)

        self.assertIn(
            "rendimiento de costos actual",
            result["EAC_assumption"]
        )

    def test_evm_report(self):
        """Verifica la presentación del informe EVM."""

        result = calculate_evm(80000, 70000, 75000, 100000)

        output = StringIO()

        with redirect_stdout(output):
            print_evm_report(result)

        report = output.getvalue()

        self.assertIn("INFORME EVM", report)
        self.assertIn("INTERPRETACIÓN", report)
        self.assertIn("107,142.86", report)
        self.assertIn("Desfavorable", report)
        self.assertIn("valor monetario", report)
        self.assertIn("Supuesto del pronóstico", report)


if __name__ == "__main__":
    unittest.main()
