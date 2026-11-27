import React from 'react';
import {
  FileType,
  Calendar,
  UploadCloud,
  ArrowUpDown,
  ArrowUp,
  ArrowDown,
  X,
  FolderKanban,
} from 'lucide-react';

export function FilterBar({
  filters,
  onChangeFilters,
  onResetFilters,
  sort,
  onChangeSort,
  showScopeToggle = false,
  isBinView = false,
  isStorageView = false,
  totalCount = 0,
}) {
  const hasActiveFilters =
    filters.type !== 'all' ||
    filters.modified !== 'any' ||
    filters.source !== 'all' ||
    Boolean(filters.search);

  const sortLabels = {
    name: sort.sortDir === 'asc' ? 'Name (A → Z)' : 'Name (Z → A)',
    created_at: sort.sortDir === 'desc' ? 'Date uploaded (Newest)' : 'Date uploaded (Oldest)',
    modified_at: sort.sortDir === 'desc' ? 'Date modified (Newest)' : 'Date modified (Oldest)',
    size_bytes: sort.sortDir === 'desc' ? 'Storage used (Largest)' : 'Storage used (Smallest)',
    trashed_at: sort.sortDir === 'desc' ? 'Date deleted (Newest)' : 'Date deleted (Oldest)',
  };

  return (
    <div className="filter-bar">
      <div className="filter-chips">
        {/* File Type Filter */}
        <label className={`filter-select-wrap ${filters.type !== 'all' ? 'active' : ''}`}>
          <FileType size={14} />
          <span>Type:</span>
          <select
            aria-label="Filter by file type"
            value={filters.type}
            onChange={(e) => onChangeFilters({ type: e.target.value })}
          >
            <option value="all">All types</option>
            {!isStorageView && <option value="folder">Folders</option>}
            <option value="document">Documents</option>
            <option value="image">Images</option>
            <option value="video">Videos</option>
            <option value="audio">Audio</option>
            <option value="archive">Archives</option>
            <option value="code">Code &amp; Text</option>
            <option value="other">Other</option>
          </select>
        </label>

        {/* Modified Filter */}
        <label className={`filter-select-wrap ${filters.modified !== 'any' ? 'active' : ''}`}>
          <Calendar size={14} />
          <span>Modified:</span>
          <select
            aria-label="Filter by modified date"
            value={filters.modified}
            onChange={(e) => onChangeFilters({ modified: e.target.value })}
          >
            <option value="any">Any time</option>
            <option value="today">Today</option>
            <option value="7d">Last 7 days</option>
            <option value="30d">Last 30 days</option>
            <option value="year">This year</option>
            <option value="custom">Custom range</option>
          </select>
        </label>

        {filters.modified === 'custom' && (
          <div className="date-range-inline">
            <input
              type="date"
              aria-label="Modified from date"
              value={filters.modifiedFrom || ''}
              onChange={(e) => onChangeFilters({ modifiedFrom: e.target.value })}
            />
            <span>to</span>
            <input
              type="date"
              aria-label="Modified to date"
              value={filters.modifiedTo || ''}
              onChange={(e) => onChangeFilters({ modifiedTo: e.target.value })}
            />
          </div>
        )}

        {/* Source Filter */}
        <label className={`filter-select-wrap ${filters.source !== 'all' ? 'active' : ''}`}>
          <UploadCloud size={14} />
          <span>Source:</span>
          <select
            aria-label="Filter by source"
            value={filters.source}
            onChange={(e) => onChangeFilters({ source: e.target.value })}
          >
            <option value="all">All sources</option>
            <option value="web_upload">Web Upload</option>
            <option value="folder_upload">Folder Upload</option>
            <option value="created_in_app">Created in Drive</option>
            <option value="shared_copy">Shared</option>
            <option value="system_sample">Workspace Sample</option>
          </select>
        </label>

        {showScopeToggle && (
          <label className={`filter-select-wrap ${filters.scope === 'all' ? 'active' : ''}`}>
            <FolderKanban size={14} />
            <select
              aria-label="Filter scope"
              value={filters.scope || 'folder'}
              onChange={(e) => onChangeFilters({ scope: e.target.value })}
            >
              <option value="folder">This folder</option>
              <option value="all">All of My Drive</option>
            </select>
          </label>
        )}

        {hasActiveFilters && (
          <button type="button" className="btn-ghost" onClick={onResetFilters} style={{ fontSize: 12.5 }}>
            <X size={14} />
            <span>Clear filters</span>
          </button>
        )}

        <span className="tabular" style={{ fontSize: 12.5, color: 'var(--text-muted)', marginLeft: 4 }}>
          {totalCount} {totalCount === 1 ? 'item' : 'items'}
        </span>
      </div>

      {/* Sort Controls */}
      <div className="sort-controls">
        <label className="filter-select-wrap">
          <ArrowUpDown size={14} />
          <span>Sort:</span>
          <select
            aria-label="Sort items by"
            value={sort.sortBy}
            onChange={(e) => {
              const nextBy = e.target.value;
              const defaultDir = nextBy === 'name' ? 'asc' : 'desc';
              onChangeSort({ sortBy: nextBy, sortDir: defaultDir });
            }}
          >
            <option value="name">Alphabetical (Name)</option>
            <option value="created_at">Date uploaded</option>
            <option value="modified_at">Date modified</option>
            <option value="size_bytes">Storage occupied</option>
            {isBinView && <option value="trashed_at">Date deleted</option>}
          </select>
        </label>

        <button
          type="button"
          className="filter-select-wrap"
          onClick={() => onChangeSort({ sortDir: sort.sortDir === 'asc' ? 'desc' : 'asc' })}
          title={sortLabels[sort.sortBy] || 'Toggle sort direction'}
        >
          {sort.sortDir === 'asc' ? <ArrowUp size={14} /> : <ArrowDown size={14} />}
          <span>{sort.sortDir === 'asc' ? 'Asc' : 'Desc'}</span>
        </button>

        {!isStorageView && (
          <button
            type="button"
            className={`filter-select-wrap ${sort.foldersFirst ? 'active' : ''}`}
            onClick={() => onChangeSort({ foldersFirst: !sort.foldersFirst })}
            title="Keep folders grouped above files"
          >
            <span>Folders first</span>
          </button>
        )}
      </div>
    </div>
  );
}
