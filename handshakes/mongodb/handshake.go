package mongodb

import (
    "encoding/binary"
	"strings"
	"github.com/anemon-ai/ghostwire"
)

// isMasterQuery is the BSON document {isMaster: int32(1)}, byte-identical to
// what mgo.v2's bson.Marshal(bson.M{"isMaster": 1}) produced; kept as a
// constant so the probe needs no BSON library.
// Modified by Anemon (2026): removed the gopkg.in/mgo.v2 dependency.
var isMasterQuery = []byte("\x13\x00\x00\x00\x10isMaster\x00\x01\x00\x00\x00\x00")

// Handshake implements the ghostwire.Handshake interface
type HandshakeMod struct {
}

func getOpQuery(collname string, query []byte) ([]byte) {

        const MSGHEADER_LEN = 16
        const OP_QUERY = 2004
        flagslen := 4
        collname_len := len(collname) + 1
        nskiplen := 4
        nretlen := 4
        qlen := len(query)
        msglen := MSGHEADER_LEN + flagslen + collname_len + nskiplen + nretlen + qlen
        out := make([]byte, msglen)
        // msg header
        binary.LittleEndian.PutUint32(out[0:], uint32(msglen))
        binary.LittleEndian.PutUint32(out[12:], OP_QUERY)
        // query msg
        idx := MSGHEADER_LEN + flagslen
        copy(out[idx:idx+collname_len], []byte(collname))
        idx += collname_len + nskiplen
        binary.LittleEndian.PutUint32(out[idx:idx+nretlen], 1)
        idx += nretlen
        copy(out[idx:idx+qlen], query)
        return out
}

func (h *HandshakeMod) GetData( dst string ) []byte {

    query_msg := getOpQuery("admin.$cmd", isMasterQuery)
    return query_msg

}

func (h *HandshakeMod) Verify( data string ) string {

    if strings.Contains( data, "maxBsonObjectSize" ) || 
		strings.Contains( data, "MongoDB" ){
         return "mongodb"
    }
    return ""

}


func RegisterHandshake() {
    var h HandshakeMod
    ghostwire.AddHandshake( "mongodb",&h )
}
