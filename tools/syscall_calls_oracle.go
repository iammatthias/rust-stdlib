// Go side of the syscall call differential (tools/syscall_check.py): real
// Statfs, Fstatfs and Getrusage calls on the host, printed field by field.
// crates/sys/examples/syscall_calls_probe.rs prints the same lines. Fields that
// change between two runs (free blocks and inodes, times) are left out.
package main

import (
	"fmt"
	"reflect"
	"runtime"
	"strings"
	"syscall"
)

var statfsFields = map[string][]string{
	"darwin": {"Bsize", "Iosize", "Blocks", "Fsid", "Owner", "Type", "Flags", "Fssubtype", "Fstypename", "Mntonname", "Mntfromname"},
	"linux":  {"Type", "Bsize", "Blocks", "Fsid", "Namelen", "Frsize", "Flags"},
}

func field(v reflect.Value) string {
	switch v.Kind() {
	case reflect.Struct: // Fsid
		return field(v.Field(0))
	case reflect.Array:
		if v.Type().Elem().Kind() == reflect.Int8 { // a C string
			var b strings.Builder
			for i := 0; i < v.Len() && v.Index(i).Int() != 0; i++ {
				b.WriteByte(byte(v.Index(i).Int()))
			}
			return b.String()
		}
		var parts []string
		for i := 0; i < v.Len(); i++ {
			parts = append(parts, fmt.Sprint(v.Index(i).Interface()))
		}
		return strings.Join(parts, ",")
	}
	return fmt.Sprint(v.Interface())
}

func statfs(name string, st *syscall.Statfs_t, err error) {
	if err != nil {
		fmt.Printf("%s err=%v\n", name, err)
		return
	}
	v := reflect.ValueOf(st).Elem()
	for _, f := range statfsFields[runtime.GOOS] {
		fmt.Printf("%s %s=%s\n", name, f, field(v.FieldByName(f)))
	}
}

func main() {
	for _, c := range [][2]string{{"root", "/"}, {"missing", "/nonexistent/path"}, {"nul", "a\x00"}} {
		var st syscall.Statfs_t
		statfs("statfs "+c[0], &st, syscall.Statfs(c[1], &st))
	}
	fd, err := syscall.Open("/", syscall.O_RDONLY, 0)
	if err != nil {
		panic(err)
	}
	var st syscall.Statfs_t
	statfs("fstatfs root", &st, syscall.Fstatfs(fd, &st))
	syscall.Close(fd)
	statfs("fstatfs closed", &st, syscall.Fstatfs(fd, &st))
	var ru syscall.Rusage
	err = syscall.Getrusage(syscall.RUSAGE_SELF, &ru)
	fmt.Printf("getrusage self err=%v maxrss>0=%v\n", err, ru.Maxrss > 0)
	fmt.Printf("getrusage 12345 err=%v\n", syscall.Getrusage(12345, &ru))
}
