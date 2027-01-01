"""Política de cierre de la ventana, independiente de Qt."""
def close_action(exit_requested, tray_available):
    if exit_requested:
        return "exit"
    return "hide" if tray_available else "confirm_exit"
