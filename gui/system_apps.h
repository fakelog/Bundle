#pragma once

class QWidget;

// Independent system-slot browser. No automatic discovery occurs at
// construction; observation, exact conditional denial and retry are explicit.
QWidget *createSystemApps(QWidget *parent = nullptr);
