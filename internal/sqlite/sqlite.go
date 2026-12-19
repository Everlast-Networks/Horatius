package sqlite

/*
#cgo LDFLAGS: -lsqlite3
#include <sqlite3.h>
#include <stdlib.h>
static int budget(void *p) { int *n=(int*)p; return --*n <= 0; }
static void install_budget(sqlite3 *db, int *n) { sqlite3_progress_handler(db, 1000, budget, n); }
static int bind_text_copy(sqlite3_stmt *s, int i, const char *v, int n) {
 return sqlite3_bind_text(s, i, v, n, SQLITE_TRANSIENT);
}
*/
import "C"
import (
	"errors"
	"fmt"
	"os"
	"sync"
	"syscall"
	"unsafe"
)

type DB struct {
	mu sync.Mutex
	handle  *C.sqlite3
}

func Open(path string, readOnly bool) (*DB, error) {
	if !readOnly {
		fd, err := syscall.Open(path, syscall.O_CREAT|syscall.O_RDWR|syscall.O_NOFOLLOW|syscall.O_NONBLOCK|syscall.O_CLOEXEC, 0600)
		if err != nil {
			return nil, err
		}
		file := os.NewFile(uintptr(fd), path)
		st, err := file.Stat()
		if err != nil || !st.Mode().IsRegular() || st.Mode().Perm()&0077 != 0 {
			file.Close()
			return nil, fmt.Errorf("unsafe database file or permissions")
		}
		file.Close()
	}
	pathText := C.CString(path)
	defer C.free(unsafe.Pointer(pathText))
	var handle *C.sqlite3
	flags := C.int(C.SQLITE_OPEN_READWRITE | C.SQLITE_OPEN_CREATE | C.SQLITE_OPEN_FULLMUTEX | C.SQLITE_OPEN_NOFOLLOW)
	if readOnly {
		flags = C.SQLITE_OPEN_READONLY | C.SQLITE_OPEN_FULLMUTEX | C.SQLITE_OPEN_NOFOLLOW
	}
	rc := C.sqlite3_open_v2(pathText, &handle, flags, nil)
	if rc != C.SQLITE_OK {
		var msg string
		if handle != nil {
			msg = C.GoString(C.sqlite3_errmsg(handle))
			C.sqlite3_close(handle)
		}
		return nil, fmt.Errorf("sqlite open %q: %s (%d)", path, msg, rc)
	}
	C.sqlite3_busy_timeout(handle, 2000)
	C.sqlite3_limit(handle, C.SQLITE_LIMIT_LENGTH, 8*1024*1024)
	C.sqlite3_limit(handle, C.SQLITE_LIMIT_SQL_LENGTH, 65536)
	database := &DB{handle: handle}
	if err := database.Exec("PRAGMA trusted_schema=OFF"); err != nil {
		database.Close()
		return nil, err
	}
	return database, nil
}

func (database *DB) Close() error {
	database.mu.Lock()
	defer database.mu.Unlock()
	if database.handle == nil {
		return nil
	}
	if C.sqlite3_close(database.handle) != C.SQLITE_OK {
		return database.err()
	}
	database.handle = nil
	return nil
}

func (database *DB) err() error { return errors.New(C.GoString(C.sqlite3_errmsg(database.handle))) }

func (database *DB) prepare(query string, args []string) (*C.sqlite3_stmt, error) {
	if database.handle == nil {
		return nil, errors.New("database closed")
	}
	sqlText := C.CString(query)
	defer C.free(unsafe.Pointer(sqlText))
	var statement *C.sqlite3_stmt
	if C.sqlite3_prepare_v2(database.handle, sqlText, -1, &statement, nil) != C.SQLITE_OK {
		return nil, database.err()
	}
	if statement == nil {
		return nil, errors.New("empty SQL")
	}
	if int(C.sqlite3_bind_parameter_count(statement)) != len(args) {
		C.sqlite3_finalize(statement)
		return nil, errors.New("incorrect SQL argument count")
	}
	for index, argument := range args {
		paramText := C.CString(argument)
		rc := C.bind_text_copy(statement, C.int(index+1), paramText, C.int(len(argument)))
		C.free(unsafe.Pointer(paramText))
		if rc != C.SQLITE_OK {
			C.sqlite3_finalize(statement)
			return nil, database.err()
		}
	}
	return statement, nil
}

func (database *DB) Exec(query string, args ...string) error {
	database.mu.Lock()
	defer database.mu.Unlock()
	statement, err := database.prepare(query, args)
	if err != nil {
		return err
	}
	defer C.sqlite3_finalize(statement)
	for {
		switch C.sqlite3_step(statement) {
		case C.SQLITE_DONE:
			return nil
		case C.SQLITE_ROW:
			continue
		default:
			return database.err()
		}
	}
}

func (database *DB) Query(query string, args ...string) ([][]string, error) {
	database.mu.Lock()
	defer database.mu.Unlock()
	statement, err := database.prepare(query, args)
	if err != nil {
		return nil, err
	}
	defer C.sqlite3_finalize(statement)
	var out [][]string
	total := 0
	budget := (*C.int)(C.malloc(C.size_t(4)))
	if budget == nil {
		return nil, errors.New("allocation failed")
	}
	*budget = 100000
	C.install_budget(database.handle, budget)
	defer func() { C.sqlite3_progress_handler(database.handle, 0, nil, nil); C.free(unsafe.Pointer(budget)) }()
	for {
		switch C.sqlite3_step(statement) {
		case C.SQLITE_DONE:
			return out, nil
		case C.SQLITE_ROW:
			columnCount := int(C.sqlite3_column_count(statement))
			row := make([]string, columnCount)
			for index := range row {
				text := C.sqlite3_column_text(statement, C.int(index))
				if text != nil {
					total += int(C.sqlite3_column_bytes(statement, C.int(index)))
					if total > 16*1024*1024 {
						return nil, errors.New("query result budget exceeded")
					}
					row[index] = C.GoStringN((*C.char)(unsafe.Pointer(text)), C.sqlite3_column_bytes(statement, C.int(index)))
				}
			}
			out = append(out, row)
		default:
			return nil, database.err()
		}
	}
}
