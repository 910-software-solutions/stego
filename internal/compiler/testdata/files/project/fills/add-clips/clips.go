// Package addclips is the fill of the command add-clips: it adds up to 1,000 clips with their sounds in one request.
package addclips

import (
	"context"

	commands "example.com/shop/out/commands"
)

// New gives the fill of add-clips.
func New() commands.AddClipsFill { return addClips }

func addClips(ctx context.Context, request *commands.AddClipsRequest, h *commands.AddClipsHandle) (*commands.AddClipsResponse, error) {
	albums, err := commands.AlbumRepository(h)
	if err != nil {
		return nil, err
	}
	album, err := albums.Get(ctx, request.AlbumId)
	if err != nil {
		return nil, err
	}
	rows := make([]commands.Clip, len(request.Clips))
	for i, clip := range request.Clips {
		rows[i] = commands.Clip{AlbumID: album.ID(), Name: clip.Name, Seconds: &clip.Seconds}
		// The runtime has checked that each file that the request names is there, and no other.
		if clip.Sound != "" {
			if rows[i].Sound, err = h.File(clip.Sound); err != nil {
				return nil, err
			}
		}
	}
	clips, err := commands.ClipRepository(h)
	if err != nil {
		return nil, err
	}
	// One call checks and decides each row, and writes the rows and their files together.
	added, err := clips.CreateAll(ctx, rows, album)
	if err != nil {
		return nil, err
	}
	response := &commands.AddClipsResponse{}
	for _, clip := range added {
		response.ClipIds = append(response.ClipIds, clip.ID())
	}
	return response, nil
}
