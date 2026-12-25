#pragma once

class QWidget;

// Passive registry browser with exact-revision permission review and a
// separate, explicitly confirmed reduction of one saved required builtin.
// The deadline is not a way to substitute commands, paths or trust policy.
QWidget *createManagedApps(int deadlineMs = 60000);
