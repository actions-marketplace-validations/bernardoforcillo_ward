module example.com/demo

go 1.22

require (
	github.com/gin-gonic/gin v1.9.1
	golang.org/x/text v0.14.0 // indirect
)

require github.com/stretchr/testify v1.8.4

replace github.com/gin-gonic/gin => github.com/fork/gin v1.9.2
