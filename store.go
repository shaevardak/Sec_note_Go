package main

import (
	"database/sql"
	"time"
)

type Note struct {
	ID        int64  `json:"id"`
	Title     string `json:"title"`
	Content   string `json:"content"`
	CreatedAt string `json:"createdAt"`
}

// NotesRepository — вся работа с БД. Все значения передаются через "?",
// поэтому ввод пользователя никогда не становится частью SQL-команды.
type NotesRepository struct {
	db *sql.DB
}

func OpenStore(dsn string) (*NotesRepository, error) {
	db, err := sql.Open(driverName, dsn)
	if err != nil {
		return nil, err
	}
	db.SetMaxOpenConns(1) // SQLite: один писатель, так проще и безопаснее
	_, err = db.Exec(`CREATE TABLE IF NOT EXISTS notes (
		id         INTEGER PRIMARY KEY AUTOINCREMENT,
		owner      TEXT NOT NULL,
		title      TEXT NOT NULL,
		content    TEXT NOT NULL,
		created_at TEXT NOT NULL
	)`)
	if err != nil {
		db.Close()
		return nil, err
	}
	return &NotesRepository{db: db}, nil
}

func (r *NotesRepository) Close() error { return r.db.Close() }

func (r *NotesRepository) Add(owner, title, content string) (Note, error) {
	now := time.Now().UTC().Format(time.RFC3339)
	res, err := r.db.Exec(
		`INSERT INTO notes (owner, title, content, created_at) VALUES (?, ?, ?, ?)`,
		owner, title, content, now)
	if err != nil {
		return Note{}, err
	}
	id, err := res.LastInsertId()
	if err != nil {
		return Note{}, err
	}
	return Note{ID: id, Title: title, Content: content, CreatedAt: now}, nil
}

// List: пустой q — все заметки владельца. Иначе точный поиск подстроки.
// instr() ищет именно текст, поэтому % и _ не работают как шаблоны (в отличие от LIKE).
func (r *NotesRepository) List(owner, q string) ([]Note, error) {
	var (
		rows *sql.Rows
		err  error
	)
	if q == "" {
		rows, err = r.db.Query(
			`SELECT id, title, content, created_at FROM notes WHERE owner = ? ORDER BY id DESC`, owner)
	} else {
		rows, err = r.db.Query(
			`SELECT id, title, content, created_at FROM notes
			 WHERE owner = ? AND (instr(title, ?) > 0 OR instr(content, ?) > 0)
			 ORDER BY id DESC`, owner, q, q)
	}
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	notes := []Note{}
	for rows.Next() {
		var n Note
		if err := rows.Scan(&n.ID, &n.Title, &n.Content, &n.CreatedAt); err != nil {
			return nil, err
		}
		notes = append(notes, n)
	}
	return notes, rows.Err()
}

// Delete удаляет только заметку этого владельца. false — не найдена.
func (r *NotesRepository) Delete(owner string, id int64) (bool, error) {
	res, err := r.db.Exec(`DELETE FROM notes WHERE id = ? AND owner = ?`, id, owner)
	if err != nil {
		return false, err
	}
	n, err := res.RowsAffected()
	return n > 0, err
}
