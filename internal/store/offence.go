package store

import (
	"fmt"
	"time"
)

func (stateDB *State) RecordOffence(ip, scope string, now time.Time, window time.Duration) (int, error) {
	const format = "2006-01-02T15:04:05.000000000Z"
	for _, query := range []string{"CREATE TABLE IF NOT EXISTS offences(id INTEGER PRIMARY KEY,ip TEXT NOT NULL,scope TEXT NOT NULL,observed TEXT NOT NULL)", "CREATE INDEX IF NOT EXISTS offences_ip_time ON offences(ip,observed)", "DELETE FROM offences WHERE id IN (SELECT id FROM offences ORDER BY id DESC LIMIT -1 OFFSET 49999)"} {
		if err := stateDB.DB.Exec(query); err != nil {
			return 0, err
		}
	}
	if err := stateDB.DB.Exec("DELETE FROM offences WHERE observed < ?", now.Add(-7*24*time.Hour).UTC().Format(format)); err != nil {
		return 0, err
	}
	if err := stateDB.DB.Exec("INSERT INTO offences(ip,scope,observed) VALUES(?,?,?)", ip, scope, now.UTC().Format(format)); err != nil {
		return 0, err
	}
	rows, err := stateDB.DB.Query("SELECT count(*) FROM offences WHERE ip=? AND observed>=? AND observed<=?", ip, now.Add(-window).UTC().Format(format), now.UTC().Format(format))
	if err != nil {
		return 0, err
	}
	var count int
	_, err = fmt.Sscan(rows[0][0], &count)
	return count, err
}
