package store

import (
	"testing"
	"time"
)

func TestOffenceHistoryAcrossProtocolsAndRestart(test *testing.T) {
	dir := test.TempDir()
	stateDB, err := OpenState(dir)
	if err != nil {
		test.Fatal(err)
	}
	now := time.Now().UTC()
	if count, err := stateDB.RecordOffence("10.2.3.4", "ssh", now, time.Hour); err != nil || count != 1 {
		test.Fatal(count, err)
	}
	stateDB.DB.Close()
	stateDB, err = OpenState(dir)
	if err != nil {
		test.Fatal(err)
	}
	defer stateDB.DB.Close()
	if count, err := stateDB.RecordOffence("10.2.3.4", "http", now.Add(time.Minute), time.Hour); err != nil || count != 2 {
		test.Fatal(count, err)
	}
	if count, err := stateDB.RecordOffence("10.2.3.4", "ssh", now.Add(2*time.Hour), time.Hour); err != nil || count != 1 {
		test.Fatal(count, err)
	}
}
