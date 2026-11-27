import React from 'react';
import {
  Folder,
  FileText,
  Image as ImageIcon,
  Film,
  Music,
  FileArchive,
  FileCode2,
  File as GenericFileIcon,
} from 'lucide-react';
import { CATEGORY_META } from '../utils/format.js';

export function FileIcon({ item, size = 20, filledFolder = true }) {
  const category = item?.isFolder ? 'folder' : item?.category || 'other';
  const meta = CATEGORY_META[category] || CATEGORY_META.other;

  if (category === 'folder') {
    return (
      <Folder
        size={size}
        color={meta.color}
        fill={filledFolder ? meta.color : 'none'}
        style={{ flexShrink: 0, opacity: filledFolder ? 0.85 : 1 }}
      />
    );
  }

  const icons = {
    document: FileText,
    image: ImageIcon,
    video: Film,
    audio: Music,
    archive: FileArchive,
    code: FileCode2,
    other: GenericFileIcon,
  };
  const IconComp = icons[category] || GenericFileIcon;
  return <IconComp size={size} color={meta.color} style={{ flexShrink: 0 }} />;
}
