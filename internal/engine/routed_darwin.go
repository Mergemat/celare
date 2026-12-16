package engine

import (
	"io"
	"os"

	"github.com/Mergemat/celare/internal/flowbridge"
)

func ServeRoutedChild(stdin io.Reader, stdout io.Writer, control *os.File) error {
	c, err := flowbridge.New(control)
	if err != nil {
		return err
	}
	defer c.Close()
	return serveChild(stdin, stdout, c)
}
