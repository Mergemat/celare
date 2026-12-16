package engine

import (
	"bufio"
	"io"
	"os"

	"github.com/Mergemat/celare/internal/flowbridge"
)

type routedChild struct {
	*flowbridge.Client
	direct *directDialer
}

func ServeRoutedChild(stdin io.Reader, stdout io.Writer, control *os.File) error {
	c, err := flowbridge.New(control)
	if err != nil {
		return err
	}
	defer c.Close()
	return serveChild(stdin, stdout, &routedChild{c, new(directDialer)})
}

func (c *routedChild) install(index int) error            { return c.direct.install(index) }
func (c *routedChild) serve(r *bufio.Reader, w io.Writer) { c.direct.serve(r, w) }
