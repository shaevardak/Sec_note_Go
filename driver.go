package main

// Единственное место, где зависит от конкретного SQLite-драйвера.
// modernc.org/sqlite — чистый Go, gcc не нужен (удобно на Windows).
import _ "modernc.org/sqlite"

const driverName = "sqlite"
