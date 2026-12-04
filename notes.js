const express = require('express');
const mongoose = require('mongoose');
const Note = require('../models/Note');
const appEvents = require('../events/appEvents');
const { verifyToken } = require('../middleware/auth');

const router = express.Router();
router.use(verifyToken); // every notes route is protected

const isValidId = (id) => mongoose.isValidObjectId(id);

// Users only touch their own notes; admins can touch any.
const scope = (req) => (req.user.role === 'admin' ? {} : { owner: req.user.id });

// GET /api/notes
router.get('/', async (req, res) => {
  const notes = await Note.find(scope(req)).sort({ createdAt: 1 });
  res.json(notes);
});

// GET /api/notes/:id
router.get('/:id', async (req, res) => {
  if (!isValidId(req.params.id)) return res.status(400).json({ message: 'Invalid note id' });
  const note = await Note.findOne({ _id: req.params.id, ...scope(req) });
  if (!note) return res.status(404).json({ message: 'Note not found' });
  res.json(note);
});

// POST /api/notes
router.post('/', async (req, res) => {
  const { title, content } = req.body || {};
  if (!title || !content) return res.status(400).json({ message: 'title and content are required' });

  const note = await Note.create({ title, content, owner: req.user.id });
  appEvents.emit('note:created', { username: req.user.username, title });
  res.status(201).json(note);
});

// PUT /api/notes/:id
router.put('/:id', async (req, res) => {
  if (!isValidId(req.params.id)) return res.status(400).json({ message: 'Invalid note id' });
  const { title, content } = req.body || {};
  const update = {};
  if (title) update.title = title;
  if (content) update.content = content;

  const note = await Note.findOneAndUpdate({ _id: req.params.id, ...scope(req) }, update, {
    new: true,
  });
  if (!note) return res.status(404).json({ message: 'Note not found' });
  res.json(note);
});

// DELETE /api/notes/:id
router.delete('/:id', async (req, res) => {
  if (!isValidId(req.params.id)) return res.status(400).json({ message: 'Invalid note id' });
  const note = await Note.findOneAndDelete({ _id: req.params.id, ...scope(req) });
  if (!note) return res.status(404).json({ message: 'Note not found' });
  appEvents.emit('note:deleted', { username: req.user.username, id: note._id });
  res.json({ message: 'Note deleted' });
});

module.exports = router;
