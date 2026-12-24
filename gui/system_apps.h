#pragma once

class QWidget;

// Independent system-slot browser. No automatic discovery occurs at
// construction; observation and exact conditional required denial are explicit.
QWidget *createSystemApps(QWidget *parent = nullptr);
