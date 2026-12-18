import questionary
from questionary import Choice, Separator

from warden.ui.theme import QUESTION_STYLE

__all__ = [
    "Choice",
    "Separator",
    "UserAbort",
    "ask_checkbox",
    "ask_confirm",
    "ask_select",
    "ask_text",
]

QMARK = "❯"


class UserAbort(Exception):
    pass


def _ask(question):
    answer = question.ask()
    if answer is None:
        raise UserAbort()
    return answer


def ask_text(message: str, default: str = "", validate=None) -> str:
    return _ask(
        questionary.text(
            message, default=default, validate=validate, style=QUESTION_STYLE, qmark=QMARK
        )
    )


def ask_confirm(message: str, default: bool = False) -> bool:
    return _ask(questionary.confirm(message, default=default, style=QUESTION_STYLE, qmark=QMARK))


def ask_select(message: str, choices: list) -> str:
    return _ask(
        questionary.select(
            message,
            choices=choices,
            style=QUESTION_STYLE,
            qmark=QMARK,
            instruction="(flèches pour naviguer, entrée pour valider)",
        )
    )


def ask_checkbox(message: str, choices: list, validate=None) -> list[str]:
    return _ask(
        questionary.checkbox(
            message,
            choices=choices,
            validate=validate,
            style=QUESTION_STYLE,
            qmark=QMARK,
            instruction="(espace : cocher, a : tout, i : inverser, entrée : valider)",
        )
    )
